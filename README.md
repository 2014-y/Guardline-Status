<div align="center">

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/hero-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/hero-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.webp"><img src="docs/images/hero-light.webp" width="100%" alt="Guardline Status：网络、代理与 Claude 环境，集中于一个桌面面板"></picture>

<br>

[![最新版本](https://img.shields.io/badge/%E6%9C%80%E6%96%B0%E7%89%88%E6%9C%AC-v3.4.11-2563eb?style=flat-square&labelColor=1f2a3d)](https://github.com/2014-y/Guardline-Status/releases/latest) [![Windows](https://img.shields.io/badge/Windows-10%20/%2011%20%C2%B7%20x64-2563eb?style=flat-square&labelColor=1f2a3d)](#下载) [![macOS](https://img.shields.io/badge/macOS-10.15%2B%20%C2%B7%20Universal-2563eb?style=flat-square&labelColor=1f2a3d)](#下载) [![许可证](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-MIT-2563eb?style=flat-square&labelColor=1f2a3d)](LICENSE)

[**下载**](#下载)　·　[功能](#功能)　·　[工作原理](#工作原理)　·　[核心技术](#核心技术)　·　[系统架构](#系统架构)　·　[快速开始](#快速开始)　·　[使用指南](#使用指南)　·　[常见问题](#常见问题)　·　[更新日志](#更新日志)　·　[源码](#源码)

</div>

<br>

**Guardline Status** 是一款面向 Windows 与 macOS 的桌面面板，将网络设备、代理与 Claude 运行环境集中管理。组件均已内置，安装后即可使用。

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/features-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/features-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/features-dark.webp"><img src="docs/images/features-light.webp" width="100%" alt="出口保护、双线路接入、流量分析、独立环境、本机环境、本机代理"></picture>

<br>

## 适用场景

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/scenes-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/scenes-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/scenes-dark.webp"><img src="docs/images/scenes-light.webp" width="100%" alt="适用场景：家庭与办公室、酒店与临时办公、户外、没有设备、隔离运行 Claude、多个账号"></picture>

<details>
<summary><b>场景说明</b></summary>
<br>

| 场景 | 使用方式 |
| :--- | :--- |
| **家⁠庭⁠与⁠办⁠公⁠室** | 以有线宽带为主线路，同时保持一个上级 Wi‑Fi 作为备用；宽带中断后自动切换，全部终端无需重新设置 |
| **酒⁠店⁠与⁠临⁠时⁠办⁠公** | 在“无线接入”中连接场所 Wi‑Fi，需要网页登录时自动打开认证页面；电脑、手机与平板继续连接 Guardline 自身的 Wi‑Fi |
| **户⁠外⁠与⁠无⁠宽⁠带⁠环⁠境** | 为设备接入 4G / 5G 上网卡，或通过数据线使用手机共享网络 |
| **未⁠携⁠带⁠设⁠备** | 启用“本机代理”，导入订阅后由电脑直接联网，独立环境与本机环境均可正常使用 |
| **隔⁠离⁠运⁠行⁠ ⁠C⁠l⁠a⁠u⁠d⁠e** | 在“独立环境”中运行 Claude 桌面版与命令行工具，仅开放所需的项目文件夹 |
| **多⁠账⁠号⁠与⁠多⁠项⁠目** | 在“本机环境”中为每个账号保留独立的登录信息与浏览资料，按需切换 |

</details>

<br>

## 功能

### 网络管理

查看线路、设备与终端，异常位置一目了然。

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/monitor-dark.webp"><img src="docs/screenshots/monitor-light.webp" width="49%" alt="运行监控"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/devices-dark.webp"><img src="docs/screenshots/devices-light.webp" width="49%" alt="终端管理"></picture>
</p>

<p align="center"><sub><b>运行监控</b>　·　<b>终端管理</b></sub></p>

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/wifi-dark.webp"><img src="docs/screenshots/wifi-light.webp" width="49%" alt="无线接入"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/hotspot-dark.webp"><img src="docs/screenshots/hotspot-light.webp" width="49%" alt="无线热点"></picture>
</p>

<p align="center"><sub><b>无线接入</b>　·　<b>无线热点</b></sub></p>

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/portal-dark.webp"><img src="docs/screenshots/portal-light.webp" width="88%" alt="公共网络认证"></picture>
</p>

<p align="center"><sub><b>公共网络认证</b></sub></p>

<details>
<summary><b>功能说明</b></summary>
<br>

- **面板总览**　以拓扑图展示网络来源、设备、出口与终端，同时显示处理器、内存、芯片温度与各条线路的状态。
- **运行监控**　实时显示出口 IP、归属地、当前节点与上下行网速；可在 Guardline 与本机两个视角之间切换。
- **双线路接入**　以有线宽带为主线路，同时保持一个上级 Wi‑Fi 作为备用，主线路中断后自动切换；也可使用 4G / 5G 移动网络。
- **无线接入**　扫描附近的 Wi‑Fi 并连接，已连接过的网络自动保存，可开启自动重连。切换前自动备份无线配置，约 45 秒内未连接成功即恢复原网络。
- **公共网络认证**　连接酒店、机场、校园等需要网页登录的 Wi‑Fi 时，自动识别并打开认证页面。通过 Guardline 设备联网时，认证期间仅该页面可以访问公共网络，其他流量仍受出口保护，登录完成后自动恢复；电脑直接连接公共 Wi‑Fi 时，也可打开认证页面。
- **无线热点**　管理 2.4G 与 5G 的名称、密码、信道与信号强度，支持双频合一、隐藏名称，以及手机扫码连接。
- **终端管理**　查看各终端的实时网速、信号与累计流量，支持备注名称与一键禁网；出现新设备时发出提醒。

</details>

### 代理与流量

切换节点，查看每台终端使用了多少流量。

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/traffic-dark.webp"><img src="docs/screenshots/traffic-light.webp" width="49%" alt="流量分析"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/nodes-dark.webp"><img src="docs/screenshots/nodes-light.webp" width="49%" alt="节点管理"></picture>
</p>

<p align="center"><sub><b>流量分析</b>　·　<b>节点管理</b></sub></p>

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/connections-dark.webp"><img src="docs/screenshots/connections-light.webp" width="49%" alt="连接监控"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/local-proxy-dark.webp"><img src="docs/screenshots/local-proxy-light.webp" width="49%" alt="本机代理"></picture>
</p>

<p align="center"><sub><b>连接监控</b>　·　<b>本机代理</b></sub></p>

<details>
<summary><b>功能说明</b></summary>
<br>

- **节点管理**　并发测速、按延迟排序，可指定固定出口节点或交由系统自动择优。固定出口保存在设备中，断电重启后依然有效。
- **流量分析**　区分代理与直连流量，提供今日、近 7 天、近 30 天、本月与本年度视图；统计粒度从 5 分钟至按年可选，支持自定义时段与导出 CSV。
- **连接监控**　查看每条实时连接的来源、目标、命中规则与出口，可按终端或节点筛选，支持一键断开。
- **本机代理**　导入订阅链接或粘贴配置后即可通过本机联网，支持规则、全局、直连三种模式，以及系统代理与全局接管。

</details>

### 独立环境

在隔离的虚拟机中运行 Claude，仅能访问指定的文件夹。

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/vm-dark.webp"><img src="docs/screenshots/vm-light.webp" width="88%" alt="独立环境"></picture>
</p>

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/clip-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/clip-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/clip-dark.webp"><img src="docs/images/clip-light.webp" width="100%" alt="剪贴板互通：本机与虚拟机之间可互相复制文字、图片与文件"></picture>

<details>
<summary><b>功能说明</b></summary>
<br>

- **系统级隔离**　虚拟机仅可访问已共享的项目文件夹，无法读取本机的其他文件。
- **完整工作台**　预装 Claude 桌面版、命令终端、浏览器与开发工具，在面板内统一管理账号、插件与项目。
- **自动选择出口**　依次使用 Guardline 设备的节点、本机代理与其他已运行的代理程序；本机网络经核实位于海外时，也可直接使用。均不可用时不会启动，并提示处理方法；使用中线路变化时给出提示，全部失效则立即停止联网。
- **高刷新率**　自动识别屏幕刷新率，按硬件性能匹配最佳帧率，并实时显示当前帧率；性能不足时自动降低，稳定后恢复。
- **顺畅协作**　支持与本机互相复制粘贴文字、图片与文件；画面可分离为独立窗口，移至其他屏幕使用。
- **按需运行**　启动前自动检测虚拟化、内存、处理器与硬盘空间，并合理分配资源；仅在手动启动后运行。
- **远程开发**　可连接自有服务器，或通过异地组网访问其他网络中的设备。

**剪贴板互通**

本机与虚拟机是两套独立的系统，剪贴板需要逐项转换。面板支持双向复制，并处理了以下细节：

| 内容 | 处理方式 |
| :--- | :--- |
| **文⁠字** | 单次最大 2 MB；从虚拟机传回相同内容时，保留本机原有的表格与网页格式 |
| **图⁠片** | 最大 20 MB 或 4000 万像素；以摘要识别重复内容，不重复传输 |
| **文⁠件** | 复制时只记录，按下粘贴后才开始传输；剪贴板内容更换后，自动清理临时文件 |

读取与写入前后都会核对剪贴板的版本。传输期间用户复制了新的内容，则放弃旧的结果，不会覆盖刚刚复制的内容。

</details>

### 本机环境

为每个账号保留独立的浏览器、时区与登录信息。

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/environment-dark.webp"><img src="docs/screenshots/environment-light.webp" width="49%" alt="快捷设置"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/browser-dark.webp"><img src="docs/screenshots/browser-light.webp" width="49%" alt="独立浏览器"></picture>
</p>

<p align="center"><sub><b>快捷设置</b>　·　<b>独立浏览器</b></sub></p>

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/env-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/env-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/env-dark.webp"><img src="docs/images/env-light.webp" width="100%" alt="独立环境在虚拟机中运行，系统与文件均与本机分离；本机环境直接在本机运行，账号与浏览资料分开"></picture>

<details>
<summary><b>功能说明</b></summary>
<br>

- **跟随出口**　识别当前出口所在的国家与城市，使浏览器、Claude 与常用开发工具的时区、语言和位置保持一致，覆盖 206 个国家和地区。退出面板后恢复本机原有设置。
- **独立浏览器**　内置 Firefox 与 Chromium，也可选用本机已安装的浏览器；浏览资料与日常使用相互分离。
- **账号备份**　登录信息与浏览资料按账号独立保存，可随时切换；切换前校验完整性，意外中断后可恢复原账号。
- **跨设备迁移**　设置密码后导出为 `.glid` 加密包，在其他电脑上导入即可继续使用。
- **环境检测**　检查出口 IP、DNS 与 WebRTC，对比本机与网站实际读取到的信息。
- **桌面悬浮窗**　常驻显示当前时区、时间与出口位置，可展开与拖动。

**独立环境与本机环境的选择**

| | 独立环境 | 本机环境 |
| :--- | :--- | :--- |
| **运⁠行⁠位⁠置** | Guardline 虚拟机 | 本机系统 |
| **隔⁠离⁠范⁠围** | 系统与文件均与本机分离，仅可访问已共享的文件夹 | 账号、浏览资料、时区与语言相互分离 |
| **资⁠源⁠占⁠用** | 内存至少 8 GB，预留 20 GB 以上硬盘空间 | 无额外要求 |
| **适⁠用⁠情⁠况** | 长时间运行任务，或不希望 Claude 接触本机文件 | 日常使用，或电脑配置不满足虚拟机要求 |

</details>

### 修复中心

点“全部检测”，找出问题并一键修复。

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/repair-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/repair-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/repair-dark.webp"><img src="docs/images/repair-light.webp" width="100%" alt="修复中心：检测、说明、修复与还原，覆盖网络、设备、客户端与面板共 14 类故障"></picture>

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/repair-dark.webp"><img src="docs/screenshots/repair-light.webp" width="49%" alt="代理占用检测"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/speedtest-dark.webp"><img src="docs/screenshots/speedtest-light.webp" width="49%" alt="网络测速"></picture>
</p>

<p align="center"><sub><b>代理占用</b>　·　<b>网络测速</b></sub></p>

<details>
<summary><b>功能说明</b></summary>
<br>

集中处理常见使用故障：点“全部检测”，面板逐项检查并将异常项目排在前面，可修复的项目一键处理，无法修复的说明原因与下一步操作。

- **代理占用**　查出占用 `127.0.0.1:7890` 等端口的软件，一键关闭并取消其后台服务与开机启动；软件退出后遗留的代理设置一并清除。
- **网络中断与网页访问**　从网卡、网关到域名解析逐段检测，指出断开的位置；同时检查 DNS、hosts 文件与系统时间。
- **网络测速**　测量下载、上传、延迟与丢包，区分宽带、节点与 Wi‑Fi 的影响。
- **设备与订阅**　检查设备连接、订阅更新与节点状态。
- **Claude、ChatGPT 与 Antigravity**　处理无响应、白屏与配置损坏；清理缓存不影响登录状态。
- **面板与系统**　检查时区语言、独立浏览器、虚拟机、界面组件与设置文件，数据异常时可从备份恢复。

关闭软件或更改系统设置前会说明影响并由用户确认；更改前自动备份，多数更改可在“修复记录”中还原。仍未解决时，可生成已隐去密码、密钥与订阅链接的诊断报告，发送给技术支持。

- **网络诊断**　依次检查设备连接、设备联网、代理运行、可用节点、出口核对与常用网站，在首个异常处停止并给出处理方法。
- **健康检查**　核对多个检测点的出口 IP、DNS、IPv6 与 WebRTC，生成可复制的检查报告。
- **异常提醒**　新设备接入、订阅即将到期、流量不足或设备温度过高时发出提醒。
- **自动恢复**　面板意外退出后自动重新打开；设备重新上线后自动恢复连接。
- **远程协助**　可快速打开 ToDesk、向日葵或 UU 远程，获取远程支持。

</details>

### 界面与体验

暗夜与浅色两种模式，主题颜色与玻璃质感均可调节。

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/themes-dark.webp"><img src="docs/screenshots/themes-light.webp" width="88%" alt="暗夜模式与浅色模式"></picture>
</p>

<details>
<summary><b>功能说明</b></summary>
<br>

- **暗夜与浅色**　暗夜模式纯黑，浅色模式纯白，可跟随系统切换。
- **主题与质感**　提供 8 种主题配色与自定义颜色；玻璃透明度、光影反光与边缘光晕均可调节，文字大小可缩放。
- **功能搜索**　按 <kbd>Ctrl</kbd> + <kbd>K</kbd>（Mac 为 <kbd>⌘</kbd> + <kbd>K</kbd>）输入关键词，直达所需功能。
- **隐私模式**　一键隐藏 IP、MAC 与订阅地址，便于截图与屏幕共享。
- **菜单排序**　左侧菜单可拖动调整顺序，常用页面置于前列。

<br>

</details>

<details>
<summary><b>全部页面一览</b></summary>
<br>

| 分组 | 页面 | 用途 | 需要设备 |
| :--- | :--- | :--- | :---: |
| 网络管理 | 面板总览 | 联网路径与设备状态总览 | 是 |
| | 运行监控 | 出口 IP、实时网速与当前节点；可切换至本机视角 | 本机视角无需 |
| | 无线接入 | 通过上级 Wi‑Fi 接入互联网 | 是 |
| | 无线热点 | Wi‑Fi 名称、密码与信号设置 | 是 |
| | 终端管理 | 已连接终端与访问控制 | 是 |
| 代理与流量 | 节点管理 | 节点切换、测速与订阅更新 | 是 |
| | 流量分析 | 代理与直连流量统计 | 是 |
| | 连接监控 | 全部终端的实时连接 | 是 |
| | 本机代理 | 未连接设备时，使用本机代理联网 | 否 |
| 环境管理 | 独立环境 | 与本机隔离的虚拟运行环境 | 否 |
| | 本机环境 | 账号、浏览器与时区管理 | 否 |
| 系统服务 | 远程协助 | 获取远程技术支持 | 否 |
| | 关于系统 | 功能说明与版本信息 | 否 |
| | 修复中心 | 常见故障的检测与修复 | 否 |
| | 设置中心 | 设备登录、外观与启动选项 | 否 |

</details>

<br>

## 工作原理

连接设备时，全部终端由设备统一联网；没有设备时，由本机代理联网。

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/flow-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/flow-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/flow-dark.webp"><img src="docs/images/flow-light.webp" width="100%" alt="连接 Guardline 设备时，终端经由设备的智能分流、出口保护与线路切换接入上级线路；独立使用时，由本机代理联网"></picture>

<details>
<summary><b>两种使用方式</b></summary>
<br>

| | 连接 Guardline 设备 | 独立使用 |
| :--- | :--- | :--- |
| **场⁠景** | 在家庭、办公室或酒店部署了 Guardline 设备（Cudy TR3000） | 未配备设备，或外出时未携带设备 |
| **功⁠能** | 全部功能：线路与热点管理、节点与流量分析、出口保护、独立环境与本机环境 | 独立环境、本机环境、本机代理、修复中心与远程协助 |
| **开⁠始** | 将电脑接入设备网络，输入管理密码登录 | 在登录窗口下方选择所需功能，直接进入 |

连接设备后，独立环境与本机环境自动沿用设备的出口；未连接设备时，可使用本机代理或电脑上已运行的代理程序。独立环境会自动选择可用的出口，均不可用时停止联网并说明原因。

</details>

<br>

## 核心技术

### 出口保护：先核对，后放行

切换线路时先暂停联网，确认出口无误后再恢复。

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/guard-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/guard-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/guard-dark.webp"><img src="docs/images/guard-light.webp" width="100%" alt="出口保护流程：发现变化、暂停转发、多点核对、恢复联网"></picture>

<details>
<summary><b>详细说明</b></summary>
<br>

更换节点、切换线路或网络波动时，出口 IP 可能在短时间内发生变化。出口保护在设备端完成核对，电脑、手机与其他终端同时受到保护，无需逐台设置。

核对时，设备经代理同时访问 5 个相互独立的检测点。网站偶尔没有回应属于正常情况，因此判断规则兼顾了严格与容错：

| 核对结果 | 处理方式 |
| :--- | :--- |
| 出口与预期一致 | 自动放行，恢复联网 |
| 多个检测点返回不同的 IP | 视为分流异常，继续拦截 |
| 有效结果不足 3 个 | 无法确认出口，不采用新的出口 IP |
| 归属地为中国大陆，或无法查询归属地 | 视为代理可能失效，不采用新的出口 IP |
| 出口已更换，且结果一致 | 说明新的出口与归属地，由用户确认后采用 |

设备开机或切换线路后默认处于拦截状态，确认出口后才会放行，因此核对尚未完成时不会以真实 IP 对外通信。

</details>

### 节点更新：可恢复的切换

先备好新节点再切换，切换失败时自动恢复。

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/update-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/update-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/update-dark.webp"><img src="docs/images/update-light.webp" width="100%" alt="节点更新流程：下载、检查、备份、切换、核对，切换失败时恢复原有节点"></picture>

<details>
<summary><b>详细说明</b></summary>
<br>

更新节点时，设备自身也依赖原有节点联网。直接覆盖配置，一旦新节点不可用，设备便会断网，也无法再下载正确的配置。面板将更新拆分为五个步骤，新节点准备妥当之后才会切换。

1. **下载**　依次尝试“设备直接下载”“设备经代理下载”“通过本机下载”三条通道，最多两轮。至少两条通道确认链接已失效时，立即停止并说明原因，不再无谓等待。
2. **检查**　下载成功不等于内容可用。服务商可能返回错误页面或空白内容，面板会确认其中确有可用的节点。
3. **备份**　保存当前的节点文件与保护规则。设备当前能够联网而备份未能完成时，放弃本次更新。
4. **切换**　写入新节点，重启代理程序，并等待其就绪。
5. **核对**　测试新节点，确认网络连通、出口与预期一致。

前三步出错时，设备设置没有任何变化；后两步出错时，自动恢复备份、重启代理程序，再次核对网络，并在提示中写明最终状态。更新前设备已经断网的，则保留新节点，不恢复同样不可用的旧节点。

</details>

### 虚拟机联网：逐条连接选路

只使用已核实的线路，没有合适的线路就停止联网。

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/egress-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/egress-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/egress-dark.webp"><img src="docs/images/egress-light.webp" width="100%" alt="虚拟机出口选择：依次为 Guardline 设备、面板本机代理、其他代理程序与本机网络，均不符合时停止联网"></picture>

<details>
<summary><b>详细说明</b></summary>
<br>

虚拟机默认通过面板内置的 SOCKS5 网关联网。网关只监听本机地址，使用随机生成的密码验证，并在每次建立连接时重新判断应当使用哪条线路。

- **显示与实际一致**　选路与界面文字使用同一个判断函数，界面显示的线路即为连接实际使用的线路。
- **不绕过保护**　流量经过设备而设备正在拦截时，直接停止联网，不会改用其他线路。
- **核实结果有归属**　每条线路单独核实所在地。更换网关或代理后，先前的结果不再有效，需要重新核实。
- **尊重已有设置**　用户设置的代理没有运行时，会给出提示，不会擅自改用本机网络。
- **限制访问范围**　网关拒绝访问本机、局域网、链路本地、运营商内网与组播地址，虚拟机无法借此通道接触家中的其他设备。

打开一个网页往往同时产生数十条连接，如果每条都完整核实一遍，便会排队至超时。网关让所有连接共用一份结果：2 秒内直接使用，2～8 秒先使用、同时在后台更新，超过 8 秒则必须等待新的结果。设备是否在线、保护是否正在拦截，始终实时查询。

</details>

### 连接重试：在握手阶段换路

网页打不开时，自动尝试其他入口。

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/retry-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/retry-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/retry-dark.webp"><img src="docs/images/retry-light.webp" width="100%" alt="连接失败时自动换路：原入口没有回应时，重新发送至同一服务商的其他入口"></picture>

<details>
<summary><b>详细说明</b></summary>
<br>

部分节点会拦截按 IP 访问的加密 DNS，表现为网络已连接，网页却全部打不开。网关为常用的加密 DNS 准备了同一服务商的其他入口：

1. 连接建立后，转发虚拟机发出的首个 TLS 握手数据，并保留一份。
2. 2.5 秒内没有回应，或连接被提前断开，即更换入口，重新发送保留的数据。
3. 一旦收到服务器的任何回应，便不再干预，避免重复提交内容。
4. 记住成功的入口，10 分钟内优先使用。

更换的只是到达服务器的路径，证书仍由虚拟机自行验证，安全性不受影响。普通网站在尚未回应就断开时，也会以同样的方式重试一次。

</details>

### 公共网络认证：单独开放的通道

连接酒店 Wi‑Fi 时，仅为登录窗口单独开放通道。

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/portal-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/portal-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/portal-dark.webp"><img src="docs/images/portal-light.webp" width="100%" alt="公共网络认证通道：认证窗口经专用通道访问上级网络，其他流量仍被出口保护拦截"></picture>

<details>
<summary><b>详细说明</b></summary>
<br>

酒店与机场的 Wi‑Fi 需要先在网页上登录，而出口保护要等代理连通后才会放行，两者相互等待，登录页面便始终无法打开。临时关闭保护虽然简单，却会让所有设备在此期间直接联网。

面板的做法是在设备上另开一条专用通道：

- **独立进程**　通道由单独的代理进程提供，只有这一进程的流量带有专用标记，防火墙与路由规则仅对该标记放行。
- **限定使用者**　仅接受已通过 SSH 登录设备的电脑，局域网内的其他设备无法使用。
- **限定用途**　不转发 UDP，不能访问设备所在的局域网，AI 服务的域名一律拒绝。
- **使用上级 DNS**　登录页面的域名往往只有场所自己的 DNS 能够解析，因此通道使用上级网络提供的 DNS。
- **及时关闭**　登录完成或出口保护放行后立即关闭，最长保持 15 分钟。

认证窗口本身也与日常浏览器分开，登录页面留下的数据不会进入其他环境。

</details>

### 无线切换：设备端自动回退

新的 Wi‑Fi 连接失败时，约 45 秒内恢复原有网络。

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/wifi-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/wifi-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/wifi-dark.webp"><img src="docs/images/wifi-light.webp" width="100%" alt="切换 Wi‑Fi：保存、连接、检查，约 45 秒内未成功时自动恢复原有网络"></picture>

<details>
<summary><b>详细说明</b></summary>
<br>

通过 Wi‑Fi 管理路由设备时，修改无线设置很可能使自己断开连接。如果由电脑负责恢复，断开之后便无能为力。

因此面板在切换前将原有配置保存在设备上，并在设备端启动检查程序：每 2 秒确认一次是否已连接到目标 Wi‑Fi，并取得 IP 地址。约 45 秒内未能成功，即恢复原有配置；原网络也无法连接时，暂停无线中继，确保设备自身的 Wi‑Fi 仍可连接。全程不依赖电脑在线。

检查时还会比较网段：上级网络与设备使用相同网段时，表面上已经连接，实际无法联网，面板会单独说明原因。

</details>

### 画面传输：自适应帧率

性能不足时降低帧率，稳定后自动恢复。

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/fps-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/fps-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/fps-dark.webp"><img src="docs/images/fps-light.webp" width="100%" alt="自适应帧率示意：显示能力下降时降低目标帧率，稳定一段时间后恢复"></picture>

<details>
<summary><b>详细说明</b></summary>
<br>

虚拟机的画面需要经过编码、传输与绘制才能显示。直接要求 144 帧，性能不足的电脑反而更加卡顿；一律限制为 60 帧，又浪费了高刷新率屏幕。面板以实际显示效果为依据，逐档调整。

- **选取合适的档位**　优先采用屏幕刷新率的整数分之一，使每一帧停留的时间一致。例如性能充足时，144 Hz 屏幕依次为 144 帧与 72 帧，最低为 60 帧。
- **迅速降低**　连续 3 秒达不到目标的 90%，即降低一档。
- **谨慎恢复**　稳定 60 秒后尝试恢复；恢复后很快又跟不上，则将等待时间加倍，最长 30 分钟，避免反复切换。
- **区分场景**　使用电池时限制为 60 帧；窗口不在前台时，系统会主动降低刷新速度，此时的测量结果不计入。
- **兼顾清晰度**　大尺寸画面默认保留原始分辨率以保证文字清晰，也可选择“流畅优先”。

工具栏显示的帧率，是画面每秒真正更新的次数，画面静止时自然会降低。

</details>

### 界面与进程：异常后自行恢复

组件崩溃或意外退出后，自动重新启动。

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/heal-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/heal-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/heal-dark.webp"><img src="docs/images/heal-light.webp" width="100%" alt="出现异常时自行恢复：界面组件、面板、代理程序、系统代理、虚拟机网络与流量记录"></picture>

<details>
<summary><b>详细说明</b></summary>
<br>

桌面程序长期运行，难免遇到组件崩溃、安全软件拦截或突然断电。面板为各个环节准备了相应的恢复方式：

| 异常情况 | 恢复方式 |
| :--- | :--- |
| **界面组件退出**（Windows） | 自动重建并重新载入，间隔由 0.3 秒逐步延长至 15 秒；期间显示文字说明，窗口仍可拖动 |
| **界面没有响应**（Windows） | 4 秒后显示提示，约 40 秒后按失败处理并重建 |
| **面板意外退出** | 守护进程将其重新打开；10 分钟内最多 3 次，避免反复崩溃；主动退出与关机时不会触发 |
| **代理内核退出** | 每 3 秒检查一次，自动重新启动；持续失败时逐步延长间隔 |
| **退出时未还原系统代理** | 下次启动先行检查，仅当系统代理仍指向面板时才会还原，不影响用户后来的设置 |
| **面板重启时虚拟机仍在运行** | 自动恢复虚拟机的网络，无需重启虚拟机 |
| **流量记录损坏** | 保留损坏的文件并重建，再从设备补回近期数据 |

设置文件采用“先写入临时文件，再整体替换”的方式保存。写入过程中断电或程序被强制结束，原有文件依然完整：

```python
with open(tmp, "wb") as fp:
    fp.write(raw)
    fp.flush()
    os.fsync(fp.fileno())      # 确认已写入硬盘
os.replace(tmp, path)          # 一次性替换，不存在写到一半的状态
```

<sub>节选自 <a href="mihomo-core/mihomo_core.py"><code>mihomo-core/mihomo_core.py</code></a>，省略了文件被占用时的重试。</sub>

</details>

### 账号数据：分层加密

备份文件即使被复制，也无法直接打开。

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/vault-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/vault-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/vault-dark.webp"><img src="docs/images/vault-light.webp" width="100%" alt="账号备份加密：本机备份使用系统保护的主密钥与单份密钥，迁移文件使用由导出密码派生的密钥"></picture>

<details>
<summary><b>详细说明</b></summary>
<br>

- **本机备份**　每份备份使用一把随机密钥，再由主密钥加密保存。Windows 的主密钥由系统的数据保护功能（DPAPI）保护，仅当前系统账户可以解密；macOS 使用与当前电脑、当前用户绑定的密钥。
- **写入后验证**　加密完成后立即解密，并与原始内容比对，一致才会登记为有效备份。
- **迁移文件**　导出密码经 PBKDF2‑SHA256 计算 60 万次得到密钥，使暴力猜测的代价大幅提高。每次导出使用新的随机盐值，相同的内容与密码也会得到不同的文件。
- **防止篡改**　使用 AES‑256‑GCM，文件损坏、被改动或密码错误时均无法打开。

</details>

### 构建：一套源码，两个系统

同一套源码，生成 Windows 与 macOS 安装包。

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/build-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/build-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/build-dark.webp"><img src="docs/images/build-light.webp" width="100%" alt="构建流程：编译模块、处理界面、组装程序与检查内容，分别生成 Windows 与 macOS 安装包"></picture>

<details>
<summary><b>详细说明</b></summary>
<br>

- **原生模块**　核心 Python 模块由 Cython 转换为 C，再编译为机器码。Windows 使用 Zig 工具链，无需安装 Visual Studio。
- **通用安装包**　macOS 版同时编译 arm64 与 x86_64，并检查核心模块是否包含两种架构，缺少任何一种即停止构建。
- **即时启动的安装程序**　浏览器与虚拟机等大文件直接存放在安装程序内部，使用时按位置读取，双击后无需先解压数百 MB。
- **安全的覆盖安装**　先检查硬盘空间，再处理旧版本；虚拟机正在运行时先正常关机；组件的版本标记最后写入，中途断电后再次运行即可重新安装。

</details>

<details>
<summary><b>其他实现细节</b></summary>
<br>

#### 修复中心：先说明，再修复，可还原

修复中心包含 14 类检测，遵循三项原则：

1. **检测只读取信息**　全部检测都不会改变任何设置，可以随时运行。
2. **修复前先备份**　备份未能写入时，放弃修改。注册表、代理、DNS、hosts 与服务的改动逐项记录原值，可在“修复记录”中还原。
3. **合并授权**　需要管理员权限的操作集中到一次系统授权中执行，不会接连弹出提示。

检测代理占用时，会查找正在运行的程序、后台服务与开机启动项，也能发现由系统端口转发造成的占用；关闭软件时一并处理对应的计划任务。网络测速使用 4 条并行连接，每 0.25 秒采样一次，去除起步阶段后计算平均值。后台检查发现同一问题持续存在才会提醒，减少误报。

#### 本机监测：直接读取系统数据

查看本机连接通常需要反复运行命令行工具，既缓慢又占用资源。在 Windows 上，面板直接调用系统接口，无需管理员权限：

- **连接与进程**　通过 IP Helper 读取每一条 TCP 连接、UDP 端口与对应的进程。
- **域名还原**　读取系统的 DNS 缓存，将 IP 地址还原为域名，不额外发送查询。
- **与设备数据关联**　以“本机地址 + 源端口”匹配设备上的连接记录，补充命中规则、出口节点与流量。
- **按需采样**　查看页面时每秒更新一次，离开后降低为每 5 秒一次。

#### 流量统计：分级存储

设备按终端分别记录代理与直连流量，面板将其保存在本机的 SQLite 数据库中，分为 5 分钟、1 小时与 1 天三级。查看短时间范围时使用细粒度数据，跨度较大时使用汇总数据，兼顾精度与速度。界面提供 5 分钟、小时、天、月、季度与年六种统计方式，支持任意起止时间与导出 CSV。

#### 窗口体验：细节由原生代码处理

以下处理针对 Windows 的无边框窗口：

- **拖动跟手**　拖动窗口的循环由 C 编写，每 4 毫秒更新一次位置；后台任务繁忙时，窗口依然紧随鼠标。
- **启动不闪烁**　窗口先以近乎透明的状态绘制，确认界面已经显示内容后才正式出现，避免白屏与黑屏。
- **多屏与缩放**　在鼠标所在的屏幕居中，超出工作区时自动缩小；最大化时保留任务栏。

</details>

<br>

## 系统架构

四层结构各自独立，单个组件退出不会影响主窗口。

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/arch-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/arch-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/arch-dark.webp"><img src="docs/images/arch-light.webp" width="100%" alt="系统架构：界面层、服务层、运行单元与设备端，分别通过本机数据通道、独立进程与 SSH 连接"></picture>

<details>
<summary><b>详细说明</b></summary>
<br>

面板由四层组成。上层只负责显示与操作，下层可以单独启动、停止与恢复，任何一个运行单元退出，都不会关闭主窗口。

**界面层**　主界面是一个完整的单文件网页，Windows 由 WebView2 绘制，macOS 由系统 WebKit 绘制，无需捆绑一整套浏览器内核。悬浮窗与认证窗口相互独立，认证窗口使用单独的数据存储，不与主界面共享登录信息。

**服务层**　后端使用 Python 3.12 编写，发布时编译为原生模块。设备管理、流量统计、本机监测、环境管理、虚拟机控制与修复中心各自成为独立模块，耗时操作均在后台线程执行。

**运行单元**　代理内核、虚拟机与独立浏览器都是单独的系统进程，仅在需要时启动。守护进程只负责一件事：面板意外退出后将其重新打开。

**设备端**　出口核对、无线回退与认证通道直接在路由设备上运行。电脑关机、休眠或断线时，这些保护依然有效。

#### 界面与后端的通信

界面需要持续刷新网速、连接与设备状态。为避免高频刷新占用窗口线程，面板启动时会在 `127.0.0.1` 上开启一条只供自身使用的数据通道：

- **长连接**　采用 HTTP/1.1 保持连接，免去每次刷新重新建立连接的开销。
- **随机令牌**　每次启动重新生成 128 位令牌，未携带令牌的请求无法读取数据，也不能执行操作。
- **增量更新**　界面随请求附上已有数据的版本号，后端据此返回发生变化的内容。
- **按页取数**　只为当前打开的页面准备数据，其他页面不占用资源。

#### 主要技术

| 部分 | 采用的技术 | 选择原因 |
| :--- | :--- | :--- |
| **后⁠端** | Python 3.12 + Cython | 便于调用系统接口，发布时编译为机器码 |
| **界⁠面** | HTML / CSS / JavaScript，单文件 | 两个系统共用同一界面，启动时一次载入 |
| **窗⁠口** | pywebview + WebView2 / WebKit | 使用系统组件绘制，不捆绑完整浏览器内核 |
| **原⁠生⁠组⁠件** | C、C#（.NET Framework 4） | 窗口拖动、程序启动与账号组件 |
| **设⁠备⁠通⁠信** | SSH（Paramiko） | 全程加密，记住设备指纹，变化时可以发现 |
| **本⁠机⁠代⁠理** | [mihomo](https://github.com/MetaCubeX/mihomo)，独立进程 | 成熟的代理内核，通过本机接口控制 |
| **虚⁠拟⁠机** | [Claude Cage](https://github.com/Lee-xeo/Claude-Cage)（已修改）+ Debian | 与本机系统隔离的完整 Linux 工作台 |
| **数⁠据⁠存⁠储** | SQLite（WAL）+ JSON | 无需安装数据库，写入过程中断也能恢复 |

</details>

<br>

## 规格与参数

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/stats-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/stats-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/stats-dark.webp"><img src="docs/images/stats-light.webp" width="100%" alt="约 7.6 万行源码、15 个功能页面、14 类故障检测、5 个独立检测点、206 个国家和地区、2 种处理器架构"></picture>

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/spec-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/spec-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/spec-dark.webp"><img src="docs/images/spec-light.webp" width="100%" alt="关键参数：5 个检测点、45 秒无线回退、15 分钟认证通道、3 条下载通道、虚拟机内存 8 GB、硬盘 20 GB、60 万次密钥计算、6 种流量统计粒度"></picture>

<details>
<summary><b>完整参数</b></summary>
<br>

| 项目 | 参数 |
| :--- | :--- |
| **出⁠口⁠检⁠测⁠点** | 5 个，并行检测，单个最长等待 8 秒 |
| **无⁠线⁠切⁠换⁠回⁠退** | 约 45 秒 |
| **认⁠证⁠通⁠道** | 最长 15 分钟 |
| **节⁠点⁠下⁠载** | 3 条通道，最多 2 轮 |
| **虚⁠拟⁠机⁠要⁠求** | 处理器至少 4 线程，内存至少 8 GB，首次安装预留 20 GB 硬盘空间 |
| **虚⁠拟⁠机⁠默⁠认⁠资⁠源** | 处理器线程数的一半（Windows 最多 16），内存的一半（最多 8 GB），可手动调整 |
| **虚⁠拟⁠机⁠画⁠面** | 跟随屏幕刷新率，实际帧率取决于电脑性能 |
| **剪⁠贴⁠板** | 文字 2 MB，图片 20 MB 或 4000 万像素 |
| **流⁠量⁠统⁠计⁠粒⁠度** | 5 分钟、小时、天、月、季度、年 |
| **地⁠区⁠覆⁠盖** | 206 个国家和地区 |
| **迁⁠移⁠文⁠件⁠加⁠密** | AES‑256‑GCM，PBKDF2‑SHA256 60 万次 |

</details>

<details>
<summary><b>设计原则与发布前检查</b></summary>
<br>

**设计原则**

| 原则 | 在产品中的体现 |
| :--- | :--- |
| **无⁠法⁠确⁠认⁠时⁠停⁠止** | 出口没有核实清楚，就不联网；备份没有完成，就不修改 |
| **修⁠改⁠可⁠以⁠还⁠原** | 节点、无线设置与系统设置在更改之前均保留原有内容 |
| **说⁠明⁠原⁠因⁠与⁠下⁠一⁠步** | 错误提示写明发生了什么、是否影响现有设置，以及应当如何处理 |
| **尊⁠重⁠用⁠户⁠设⁠置** | 只还原由面板更改的内容，不结束无关程序，不覆盖用户后来的修改 |
| **仅⁠在⁠需⁠要⁠时⁠运⁠行** | 虚拟机只能手动启动；页面不可见时降低刷新频率 |

**发布前检查**

v3.4.8 的安装包在发布前完成以下检查：

| 检查内容 | 方法 | 范围 |
| :--- | :--- | :--- |
| **节⁠点⁠更⁠新** | 在模拟的设备环境中运行 26 种情况，包括新节点不可用、代理程序无法启动、切换途中断开连接、出口变化、保护规则未通过与保存失败 | Windows、macOS |
| **安⁠装⁠完⁠整⁠性** | 安装后逐个比对 177 个程序文件，并确认原有设置没有变化 | Windows |
| **双⁠架⁠构** | 确认 92 个原生组件同时包含 arm64 与 x86_64 | macOS |
| **窗⁠口⁠与⁠任⁠务⁠栏** | 验证最大化、最小化与从后台恢复后，任务栏始终可见 | Windows |
| **虚⁠拟⁠机** | 在真实虚拟机中验证启动、页面切换、命令终端、浏览器与声音 | Windows |

**源码构成**

| 语言 | 约计行数 | 主要用途 |
| :--- | ---: | :--- |
| Python | 42,000 | 设备通信、网络、虚拟机控制、修复中心与安装程序 |
| HTML / CSS / JavaScript | 27,000 | 主界面、安装界面、账号组件界面与浏览器插件 |
| C# | 5,000 | Windows 账号与用量组件 |
| C | 2,000 | 窗口拖动、程序启动与时区组件 |

</details>

<br>

## 下载

| 系统 | 安装包 | 大小 |
| :--- | :--- | ---: |
| **Windows** 10 / 11（64 位） | [`Guardline-Status-v3.4.9-Setup.exe`](https://github.com/2014-y/Guardline-Status/releases/download/v3.4.9/Guardline-Status-v3.4.9-Setup.exe) | 884 MB |
| **macOS** 10.15 或更高版本（Apple 芯片与 Intel 芯片通用） | [`Guardline-Status-macOS-v3.4.11-Universal2.dmg`](https://github.com/2014-y/Guardline-Status/releases/download/v3.4.11/Guardline-Status-macOS-v3.4.11-Universal2.dmg) | 约 804 MB |
| **浏览器插件**（可选，适用于 Chrome / Edge） | [`Claude-Region-Plugin-v2.2.2.zip`](https://github.com/2014-y/Guardline-Status/releases/download/v3.4.9/Claude-Region-Plugin-v2.2.2.zip) | 80 KB |

> **Mac 升级提示** 普通用户无需迁移。若仍在使用内置专用组件的 macOS v3.4.8 或保留其原件的定制版，请在**首次覆盖前**按[迁移说明](docs/BUILD.md#macos-专用组件迁移)保留组件。迁移失败时请保留旧版。

Windows v3.4.9 和 macOS v3.4.11 均已内置**浏览器插件 v2.2.2**，修复了部分网页的脚本兼容性和插件开关问题。使用 Chrome 或 Edge 的用户可下载上方 ZIP，解压后在扩展管理页加载或更新，再刷新已打开的网页。

> [!NOTE]
> SHA‑256 校验值见 [Windows 与插件版本说明](https://github.com/2014-y/Guardline-Status/releases/tag/v3.4.9) 和 [macOS 版本说明](https://github.com/2014-y/Guardline-Status/releases/tag/v3.4.11)。页面中的 `Source code` 由 GitHub 自动生成，并非安装程序。

<details>
<summary><b>系统要求</b></summary>
<br>

| | Windows | macOS |
| :--- | :--- | :--- |
| **面⁠板** | Windows 10 / 11，64 位 | macOS 10.15 或更高版本，本机代理需 macOS 11 或更高版本 |
| **浏⁠览⁠器** | Firefox 与 Chromium | Firefox；使用 Chromium 需 macOS 13 或更高版本 |
| **虚⁠拟⁠机** | Windows 10 22H2 或 Windows 11，内存至少 8 GB，建议 16 GB | macOS 14 或更高版本，内存至少 8 GB，建议 16 GB |
| **设⁠备** | Cudy TR3000（可选） | Cudy TR3000（可选） |

不满足虚拟机要求时，面板会说明原因，其他功能不受影响。

</details>

<br>

## 快速开始

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/start-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/start-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/start-dark.webp"><img src="docs/images/start-light.webp" width="100%" alt="三步开始使用：安装、选择使用方式、开始使用"></picture>

<details>
<summary><b>安装步骤：Windows 与 macOS</b></summary>
<br>

**Windows**

如原安装包带有设备管理员密钥或部署方专用组件，请使用原部署方的升级包。

1. 双击安装包。首次运行需等待系统安全检查，约 1～3 分钟，请勿重复双击。
2. 如出现“Windows 已保护你的电脑”，点“更多信息”→“仍要运行”。
3. 按提示完成安装。覆盖安装会保留原有登录信息与设置。

**macOS**

1. 从 GitHub 手动下载新版 DMG。升级时先按 <kbd>⌘</kbd> + <kbd>Q</kbd> 退出面板。如需[首次迁移专用组件](docs/BUILD.md#macos-专用组件迁移)，请在下一步之前完成。
2. 打开 DMG，将 Guardline Status 拖入“应用程序”，升级时选择“替换”。在同一台 Mac 上使用原 macOS 账户打开，新版会沿用已保存的登录信息和已迁移的兼容组件。应用不会在后台自动更新。
3. 此包采用本地签名，未经 Apple 公证。首次打开如提示“无法验证开发者”，请先核对发布来源与 SHA-256。确认可信后，按系统版本操作。
   - macOS 14 及更早版本：按住 <kbd>Control</kbd> 点击图标 →“打开”→ 再次点“打开”。
   - macOS 15 及更高版本：前往“系统设置 → 隐私与安全性”，在页面底部点“仍要打开”。

</details>

<details>
<summary><b>首次使用</b></summary>
<br>

1. 阅读并同意用户协议。
2. 已有 Guardline 设备：用网线或 Wi‑Fi 接入设备网络，输入管理密码，点“立即登录”。
3. 没有设备：在登录窗口下方选择“本机代理”“本机环境”或“独立环境”，直接开始使用。

> [!TIP]
> 连接 Guardline 设备时，建议退出电脑上的其他代理程序，避免重复代理影响出口判断。找不到退出位置时，可在“修复中心”中关闭。

</details>

<br>

## 使用指南

点开所需的项目，查看操作步骤。

<details>
<summary><b>连接酒店或办公室的 Wi‑Fi</b></summary>
<br>

1. 打开“无线接入”，点“扫描附近热点”。
2. 选择场所的 Wi‑Fi，输入密码并连接，等待约半分钟。
3. 部分场所需要网页认证：面板识别后会自动打开认证页面，按提示完成登录即可，随后自动恢复网络与保护。
4. 如 5G 信号无法连接，可改选 2.4G，速率较低但覆盖更广。

45 秒内未连接成功时，设备会自动恢复原网络。认证页面未自动打开时，可在“无线接入”底部点“打开认证页面”。

</details>

<details>
<summary><b>更换出口节点</b></summary>
<br>

1. 打开“节点管理”，点“测速”，等待各节点显示延迟。
2. 点选延迟较低的节点。100 ms 以内为优，超过 300 ms 时体验较差。
3. 出口保护会重新核对出口 IP，一致后自动恢复联网。

如节点缺失或全部超时，需更新订阅。连接设备时，更新订阅仅限管理员操作。

</details>

<details>
<summary><b>首次启动独立环境</b></summary>
<br>

1. 打开“独立环境”，面板自动检测本机配置。
2. 如提示未启用虚拟化，点“启用虚拟化”，在系统授权窗口中点“是”，然后重启电脑。
3. 点“启动”，选择一个空文件夹存储数据，至少预留 20 GB，建议避开系统盘。
4. 首次启动需要数分钟，完成后登录 Claude 即可使用。

处理本机项目时，在“项目文件夹”中点“添加”，将所需文件夹共享给虚拟机。关闭面板前，建议先停止虚拟机。

</details>

<details>
<summary><b>使用本机代理联网</b></summary>
<br>

1. 打开“本机代理”，粘贴订阅链接并点“更新订阅”；也可点“粘贴配置”，直接填写服务商提供的内容。
2. 点右上角的启动按钮。
3. 开启“系统代理”，浏览器与多数软件即可联网；需要接管全部程序时，开启“全局接管”，此功能需管理员权限。

退出面板时会自动停止代理并还原系统设置。

</details>

<details>
<summary><b>关闭占用端口的代理软件</b></summary>
<br>

1. 打开“修复中心 → 代理占用”。未登录设备时，可从登录窗口进入；Windows 也可右键托盘图标，点“修复中心”。
2. 面板列出占用端口或接管网络的软件。点“彻底关闭”，会一并停止其后台服务并取消开机启动；点“仅本次关闭”，则保留开机启动。
3. 软件本身不会被卸载。需要继续使用时，在“修复记录”中点“还原”。

由系统进程、Docker 或 WSL 占用时，为避免影响使用，面板不提供关闭操作，并会说明处理方式。

</details>

<details>
<summary><b>排查网络缓慢</b></summary>
<br>

1. 暂停下载与视频播放，打开“修复中心 → 网络测速”，点“开始测速”。测速约需 40 秒，通常消耗 50～200 MB 流量。
2. 查看“本机到网关”“宽带线路”与“国际线路”三项结果，确认影响速度的环节。
3. 仅国际线路偏慢时，建议更换节点；宽带线路偏慢时，请联系宽带运营商。

</details>

<details>
<summary><b>备份账号并迁移至其他电脑</b></summary>
<br>

1. 打开“本机环境 → 账号备份”，备份当前账号。
2. 选择已备份的账号并导出，设置独立密码，得到 `.glid` 加密包。
3. 在另一台电脑的同一页面点“导入 (.glid)”，输入密码完成迁移。

请妥善保管导出密码，遗失后无法恢复。

</details>

<details>
<summary><b>导出流量记录</b></summary>
<br>

打开“流量分析”，选择时间范围；如需更细的统计，在“高级筛选”中设置粒度与起止时间，然后点“导出 CSV”，文件可用 Excel 或 WPS 打开。

</details>

<details>
<summary><b>将虚拟机画面移至其他屏幕</b></summary>
<br>

在“独立环境”中点“分离窗口”，画面会移至独立窗口，可拖动到任意屏幕。关闭该窗口或点“收回面板”即可还原，运行中的任务不受影响。

窗口较大且滚动不够流畅时，可在虚拟机设置中开启“流畅优先”，文字清晰度会略有降低。

</details>

<details>
<summary><b>快捷操作</b></summary>
<br>

| 操作 | Windows | macOS |
| :--- | :--- | :--- |
| 搜索功能 | <kbd>Ctrl</kbd> + <kbd>K</kbd> | <kbd>⌘</kbd> + <kbd>K</kbd> |
| 粘贴到虚拟机 | <kbd>Ctrl</kbd> + <kbd>V</kbd> | <kbd>⌘</kbd> + <kbd>V</kbd> |
| 退出虚拟机全屏 | <kbd>F11</kbd> | 点画面上方的“退出全屏” |
| 隐藏敏感信息 | 点窗口右上角的眼睛图标 | 点窗口右上角的眼睛图标 |
| 关闭窗口后继续运行 | 最小化到托盘，右键托盘图标可打开常用功能 | 关闭窗口后点程序坞图标重新打开 |

</details>

<br>

## 隐私与安全

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/privacy-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/privacy-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/privacy-dark.webp"><img src="docs/images/privacy-light.webp" width="100%" alt="隐私与安全：保存在本机、加密存储、加密连接、流量仅计数、两级权限、运维日志"></picture>

**运维日志**　安装版在用户签署协议后，会按设备码加密上报运维日志，例如设备通断、线路切换、出口核对与代理冲突记录，用于故障排查；不采集网页内容、聊天内容与明文密码。完整条款见首次启动时的用户协议，或“关于系统 → 隐私政策”。从源码运行时默认不上传任何日志。

<details>
<summary><b>详细说明</b></summary>
<br>

- **本地保存**　设置、账号备份、浏览资料与流量统计均保存在本机。
- **加密存储**　登录密码与 Wi‑Fi 密码加密保存，仅当前系统账户可解密；账号迁移包采用 AES‑256‑GCM 加密，密钥由导出密码派生，详见 [账号数据](#账号数据分层加密)。
- **加密连接**　面板通过 SSH 与设备通信，流量统计仅计数，不读取传输内容。
- **两级权限**　管理密码用于日常操作；修改核心设置需使用管理员密钥登录。

</details>

<br>

## 常见问题

**使用前**

<details>
<summary><b>没有 Guardline 设备，可以使用吗？</b></summary>
<br>

可以。独立环境、本机环境、本机代理、修复中心与远程协助均可独立使用。面板会自动识别电脑上已运行的代理程序，也可在“本机环境 → 代理设置”中手动指定。

</details>

<details>
<summary><b>安装包为什么接近 1 GB？</b></summary>
<br>

安装包已内置两款独立浏览器、代理程序与虚拟机组件，安装时无需再下载，在网络受限的环境中也能完成安装。

</details>

<details>
<summary><b>升级会丢失设置或虚拟机数据吗？</b></summary>
<br>

使用原系统账户覆盖安装会沿用已保存的登录信息、设置、流量记录与虚拟机数据。升级前请保存任务并关闭虚拟机。Mac 专用版首次覆盖前还需[迁移专用组件](docs/BUILD.md#macos-专用组件迁移)。

</details>

**设备与网络**

<details>
<summary><b>登录设备时提示连接超时，如何处理？</b></summary>
<br>

1. 确认电脑已接入设备的 LAN 口或其 Wi‑Fi。
2. 退出电脑上的其他代理程序后重试；也可在登录窗口点“修复中心”，检测代理占用与设备连接。
3. 设备默认地址为 `192.168.88.1`，如已修改，请填写修改后的地址，或点“查找设备”。

</details>

<details>
<summary><b>提示代理端口被占用，但找不到对应的软件，如何处理？</b></summary>
<br>

打开“修复中心 → 代理占用”，面板会显示占用端口的软件，包括没有窗口的后台服务，多数可在确认后直接关闭。软件已经退出但仍无法上网时，通常是遗留了代理设置，同一页面可一并清除。

</details>

<details>
<summary><b>连接酒店或校园 Wi‑Fi 后，没有出现认证页面，如何处理？</b></summary>
<br>

1. 在“无线接入”底部点“打开认证页面”；也可在功能搜索中输入“认证”。
2. 仍未识别到认证页面时，手动填写网络提供方给出的认证地址，通常印在提示牌或房卡上；不清楚时，可尝试该网络的网关地址。
3. 认证通道最长保持 15 分钟，超时后自动关闭，点“重新打开”即可继续。

电脑直接连接公共 Wi‑Fi、未使用 Guardline 设备时，同样适用。如提示当前设备版本不支持自动认证，请先升级设备或联系管理员。需要用户名与证书的企业网络（802.1X）不属于网页认证，暂不支持。

</details>

<details>
<summary><b>忘记管理密码，如何处理？</b></summary>
<br>

请联系设备提供方，以管理员身份登录后，在“设置中心 → 设备维护”中重置。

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
<summary><b>为什么没有“更新订阅”按钮？</b></summary>
<br>

连接设备时，更新订阅仅限管理员操作，以普通模式登录时不显示该按钮。如需更换节点，请联系设备管理员。使用“本机代理”时不受此限制。

</details>

**独立环境与本机环境**

<details>
<summary><b>独立环境提示无法启动，如何处理？</b></summary>
<br>

面板会显示具体原因。如提示未启用虚拟化，点“启用虚拟化”，在系统授权窗口中点“是”，然后重启电脑；如仍未生效，请在 BIOS 中开启 Intel VT‑x 或 AMD‑V。系统版本或内存不满足要求时，其他功能仍可正常使用。

</details>

<details>
<summary><b>独立环境提示“没有可用的出口”，如何处理？</b></summary>
<br>

独立环境需要经由已核实的海外出口联网。请登录 Guardline 设备，或启动“本机代理”，也可运行电脑上的其他代理程序，然后重新点“启动”。提示窗口中提供对应的入口。

设备的出口保护正在拦截时，独立环境同样停止联网，不会改用其他线路；请先在“面板总览”中核对出口。

</details>

<details>
<summary><b>虚拟机显示“无法联网”，如何处理？</b></summary>
<br>

通常半分钟内自动恢复。如未恢复，点“更多 → 重新连接网络”，约十余秒后恢复。

</details>

<details>
<summary><b>虚拟机能读取手机或 U 盘吗？</b></summary>
<br>

不能。虚拟机不读取本机连接的外接设备。如需使用其中的文件，请先保存到本机，再复制到虚拟机，或放入已共享的项目文件夹。

</details>

<details>
<summary><b>更换节点后，时区与语言会随之变化吗？</b></summary>
<br>

开启“时区和语言自动跟随出口”后，面板会识别新的出口位置并自动调整。退出面板后恢复本机原有设置，不影响系统的日常时间。

</details>

<details>
<summary><b>独立浏览器首次打开较慢，正常吗？</b></summary>
<br>

正常。系统需对浏览器完成安全检查，约半分钟，之后恢复正常速度。

</details>

**数据与卸载**

<details>
<summary><b>修复中心会改动哪些内容？会删除数据吗？</b></summary>
<br>

检测仅读取信息。修复前会列出将要执行的操作，经确认后才会执行；更改系统设置前自动备份，可在“修复记录”中还原。清理 Claude、ChatGPT 与 Antigravity 时仅删除界面缓存，不影响登录状态与对话。清理缓存、结束进程等操作不可还原，执行前会注明影响。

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

Windows 最新版为 **v3.4.9**，macOS 最新版为 **v3.4.11**。

<details open>
<summary><b>v3.4.11 更新内容（macOS）</b></summary>
<br>

支持将兼容的专用组件一次性迁移到本机用户目录。此后通过 GitHub 下载并覆盖安装兼容版本时，面板会自动校验并复用这些组件，沿用原有登录信息。

</details>

<details>
<summary><b>v3.4.10 更新内容（macOS）</b></summary>
<br>

- **程序坞图标**沿用应用包内带留白的图标，启动后保持原有大小。
- **Chrome 插件**修复了 macOS 限制读取配置时的安装状态误报。面板能区分“已安装”“已停用”和“待确认”，并单独显示同步结果。
- **退出应用**修复了网络检查进行时从程序坞或按 ⌘Q 退出可能引起的崩溃。
- **安装包**内置浏览器插件 v2.2.2，补齐从公开源码打包时可能遗漏的本机代理模块和网络运行库。

</details>

<details>
<summary><b>v3.4.9 更新内容（Windows）</b></summary>
<br>

- **连接监控**默认合并同一设备访问相同网站、使用相同线路的连接，支持展开明细和暂停后搜索。
- **面板布局**减少底部留白，改善字号放大时的卡片布局和全屏工具栏。
- **独立环境**修复安装进度和启动检测提示，自动分配时保留磁盘配额。分离窗口会适应目标屏幕，换屏后重新计算帧率限制。
- **浏览器插件**内置 v2.2.2，修复部分网页脚本兼容性与开关状态问题。

</details>

<details>
<summary><b>v3.4.8 更新内容</b></summary>
<br>

- **全新界面**　重新设计配色、图标与卡片，采用液态玻璃质感；暗夜模式纯黑，浅色模式纯白，光影效果可分别调节。
- **修复中心**　新增常见故障的一键检测与修复，涵盖代理端口占用、网络中断、网络测速、Claude 等客户端异常与面板自身问题，更改前自动备份。
- **公共网络认证**　连接酒店、机场、校园等需要网页登录的 Wi‑Fi 时，自动打开认证页面，登录完成后自动恢复保护。
- **独立环境出口**　依次使用设备节点、本机代理与其他代理程序，均不可用时停止联网并说明原因。
- **Guardline 虚拟机**　新增高刷新率、实时帧率、窗口分离，以及与本机互相复制粘贴；启动前自动检测本机配置。
- **功能搜索**　新增 <kbd>Ctrl</kbd> + <kbd>K</kbd> 全局搜索，菜单按网络、代理、环境与系统四组重新编排。
- **本机环境**　时区、语言与位置自动跟随出口，覆盖 206 个国家和地区。
- **独立使用**　未连接设备时，亦可使用本机代理、独立环境与本机环境。
- **稳定性**　修复开机自启后窗口黑屏、代理开启状态下重启系统后无法联网、更新订阅偶尔失败，以及全新安装后独立环境的浏览器无法显示画面的问题。
- **12 月 26 日修复**（Windows 与 macOS 版安装包）
  - 更新节点改为先下载并检查，确认无误后再切换；切换失败时自动恢复原有节点。
  - 有多个账号时，点“Claude 桌面版”或“网页浏览”可直接打开，并记住上次使用的账号。
  - 虚拟机刚启动时点“Claude 桌面版”或“网页浏览”，会等到准备好后自动打开；打不开时自动重试，并说明原因。
  - 启动虚拟机时不再闪现白屏，虚拟机的深浅色与面板保持一致。
  - “独立环境”页面底部不再留空；虚拟机画面去掉底部状态栏，“声音”移到上方工具栏。
  - 窗口最大化后从后台恢复，不再盖住任务栏（仅 Windows）。

</details>

<details>
<summary><b>历史版本</b></summary>
<br>

| 版本 | 主要变化 |
| :--- | :--- |
| v3.4.5 ～ v3.4.7 | 账号页面不再闪动，账号状态识别更准确 |
| v3.4.4 | 更新订阅调整为仅限管理员操作 |
| v3.4.3 | 修复部分电脑签署协议时点“确定”无响应的问题 |
| v3.4.2 | 修复跨系列更换订阅时预检误报的问题，优化设备维护栏的排版 |
| v3.4.1 | 修复调整菜单顺序后，重新启动时菜单无响应的问题 |
| v3.4.0 | 提供 Apple 芯片与 Intel 芯片通用的 macOS 安装包，固定出口节点断电后依然有效 |
| v3.3.2 | 修复连接中文名称的 Wi‑Fi 后被误判为失败的问题 |

完整记录见 [版本发布页](https://github.com/2014-y/Guardline-Status/releases)。

</details>

<br>

## 源码

完整源码位于本仓库，可自行查看、运行与编译，步骤见 [从源码运行与编译](docs/BUILD.md)。

<details>
<summary><b>目录结构与阅读顺序</b></summary>
<br>

```text
Guardline-Status/
├─ panel/                      面板主程序、界面与打包脚本
│  ├─ router_panel.py          程序入口：设备连接、流量统计与出口保护
│  ├─ ui.html                  主界面
│  ├─ local_monitor.py         本机连接、进程与网络环境监测
│  ├─ isolation_hub.py         本机环境、账号备份与独立浏览器
│  ├─ guardline_vm.py          虚拟机：启动、停止与状态
│  ├─ guardline_vm_net.py      虚拟机：选路、网关与断线恢复
│  ├─ guardline_vm_view.py     虚拟机：画面嵌入
│  ├─ guardline_vm_skin.py     虚拟机：工作台外观与自适应帧率
│  ├─ guardline_vm_clip.py     虚拟机：剪贴板互通
│  ├─ guardline_vm_host.py     虚拟机：配置检测与资源分配
│  ├─ net_portal.py            公共网络认证：电脑端
│  ├─ net_portal_dev.py        公共网络认证：设备端组件
│  ├─ repair_center.py         修复中心：检测与修复
│  ├─ repair_sys.py            修复中心：系统接口、备份与还原
│  ├─ webview_guard.py         界面组件自动恢复
│  ├─ float_hud.py             桌面悬浮窗
│  ├─ rp_drag.c                原生窗口拖动
│  ├─ claude_tools/            Windows 账号与用量组件（C#）
│  ├─ claude_env_extension/    浏览器插件
│  ├─ installer_main.py        Windows 安装程序
│  ├─ build_package.py         Windows 打包脚本
│  └─ build_macos.py           macOS 打包脚本
├─ mihomo-core/                本机代理的管理模块
└─ docs/                       编译说明、配图与界面截图
```

**建议的阅读顺序**

- 了解选路规则：[`guardline_vm_net.py`](panel/guardline_vm_net.py) 中的 `pick_egress`，全部判断集中于一个函数。
- 了解认证通道：[`net_portal_dev.py`](panel/net_portal_dev.py)，设备端脚本附有完整注释。
- 了解改动与还原：[`repair_sys.py`](panel/repair_sys.py) 中的 `Batch`。
- 了解界面恢复：[`webview_guard.py`](panel/webview_guard.py)，不足 300 行，可独立阅读。

从源码运行（Windows，需要 64 位 Python 3.12）：

```powershell
cd panel
python -m pip install -r requirements.txt
python router_panel.py
```

编译安装包的步骤见 [从源码运行与编译](docs/BUILD.md)。部署密钥、日志服务器地址以及体积较大的第三方引擎不包含在源码中。

</details>

<br>

## 反馈与支持

- 问题与建议请提交至 [Issues](https://github.com/2014-y/Guardline-Status/issues)，并注明系统版本、面板版本与操作步骤。
- 提交截图前请开启隐私模式，切勿公开管理密码、订阅链接或密钥。

<br>

## 许可证

源码与文档以 [MIT License](LICENSE) 授权。第三方组件的来源与许可见 [第三方组件声明](THIRD-PARTY-NOTICES.md)。

Claude 与 Claude Code 是 Anthropic 的产品，Guardline Status 与 Anthropic 没有隶属关系。使用时请遵守所在地区的法律法规与相关服务条款。

<div align="center">
<br>
<sub>界面截图均为演示数据：IP 地址取自 RFC 5737 文档专用网段与示例内网，设备、Wi‑Fi 与节点名称均为虚构。</sub>
<br><br>
<sub>© 2014-y · Guardline Status</sub>
</div>
