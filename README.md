<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:ffc93c,45:ff7a33,100:f23d0f&height=200&section=header&text=Guardline%20Status&fontSize=56&fontColor=ffffff&animation=fadeIn&fontAlignY=36&desc=%E8%B7%AF%E7%94%B1%E5%99%A8%E6%8E%A7%E5%88%B6%E9%9D%A2%E6%9D%BF%20%C2%B7%20AI%20%E7%8E%AF%E5%A2%83%E5%B7%A5%E4%BD%9C%E5%8F%B0%20%C2%B7%20Windows%20%26%20macOS&descSize=17&descAlignY=60" width="100%" alt="Guardline Status" />

<img src="docs/logo.png" width="104" height="104" alt="Guardline Status Logo" />

### 一个桌面软件，两种用法：管好 Guardline 路由器，或者单机打造干净一致的 AI 使用环境

[![最新版](https://img.shields.io/github/v/release/2014-y/Guardline-Status?label=%E6%9C%80%E6%96%B0%E7%89%88&color=ff5a1f&style=for-the-badge)](https://github.com/2014-y/Guardline-Status/releases/latest)
[![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078d7?style=for-the-badge&logo=windows&logoColor=white)](#-下载)
[![macOS](https://img.shields.io/badge/macOS-Universal2-18181b?style=for-the-badge&logo=apple&logoColor=white)](#-下载)
[![License](https://img.shields.io/badge/License-MIT-1f1f1f?style=for-the-badge)](LICENSE)

[下载](#-下载) · [系统要求](#-系统要求) · [快速上手](#-快速上手) · [功能一览](#-功能一览) · [常见问题](#-常见问题) · [更新日志](#-更新日志)

<br />

<img src="docs/screenshots/env-quick.png" width="92%" alt="环境空间 · 快捷设置" />

<sub>📸 所有截图均为演示数据：公网 IP 使用 RFC 5737 文档保留地址，设备、Wi‑Fi 与节点名称均为虚构。</sub>

</div>

---

## ✨ 它能做什么

**Guardline Status** 是一个原生桌面应用（Windows 与 macOS 功能一致），装好即用，不需要配置任何编程环境。

| | 🛡️ 有 Guardline 路由器（Cudy TR3000） | 💻 没有路由器，单机使用 |
| :--- | :--- | :--- |
| **一句话** | 路由器的图形化遥控器和仪表盘 | 一个能让 AI 工具"看到"一致地区环境的工作台 |
| **主要功能** | 出口门禁与链路监控、无线桥接、固定出口节点、分流流量账单、终端设备管理 | 环境空间、AI 虚拟定位、内置双内核隔离浏览器、Cage 虚拟机沙箱、本机代理 |
| **怎么开始** | 电脑连上路由器 → 输入设备密钥登录 | 关掉登录窗口，直接进入「环境空间」 |

> [!TIP]
> 两种用法可以同时使用。连着路由器时，环境空间和 Cage 会自动走路由器专线；没有路由器时，侧边栏会自动收起路由器专属菜单，只保留单机能用的功能。

---

## 📦 下载

请前往 [**Releases 最新版**](https://github.com/2014-y/Guardline-Status/releases/latest)，**只需下载与你电脑对应的那一个文件**：

| 你的电脑 | 下载文件 | 大小 |
| :--- | :--- | :---: |
| 🖥️ Windows 10 / 11（64 位） | [`Guardline-Status-v3.4.8-Setup.exe`](https://github.com/2014-y/Guardline-Status/releases/latest/download/Guardline-Status-v3.4.8-Setup.exe) | 约 879 MB |
| 🍎 Mac（M 系列与 Intel 芯片通用） | [`Guardline-Status-macOS-v3.4.8-Universal2.dmg`](https://github.com/2014-y/Guardline-Status/releases/latest/download/Guardline-Status-macOS-v3.4.8-Universal2.dmg) | 约 798 MB |
| 🧩 浏览器区域环境插件（可选） | [`Claude-Region-Plugin-v2.0.0.zip`](https://github.com/2014-y/Guardline-Status/releases/latest/download/Claude-Region-Plugin-v2.0.0.zip) | 约 65 KB |

安装包体积较大，是因为已经**离线内置**了全部组件：界面运行库（WebView2）、火狐 Firefox 与指纹 Chromium 两个隔离浏览器内核、Cage 虚拟机引擎（QEMU / Lima）、Mihomo 代理内核和区域环境插件。新电脑断网也能装好直接用。

> [!NOTE]
> Releases 页面里的 `Source code (zip / tar.gz)` 是 GitHub 自动生成的说明文档压缩包，**不是安装程序**，请下载上表中的 `.exe` 或 `.dmg`。每个版本的 SHA‑256 校验值写在对应的 Release 说明里。

---

## 🧰 系统要求

| 项目 | Windows | macOS |
| :--- | :--- | :--- |
| **面板本体** | Windows 10 / 11，64 位（x64） | macOS 10.15 Catalina 及以上，Apple 芯片与 Intel 通用 |
| **内置火狐 Firefox** | Windows 10+ | macOS 10.15+ |
| **内置指纹 Chromium** | Windows 10+ | macOS 13+（10.15～12 会**自动改用内置火狐**，无需操作） |
| **Cage 虚拟机（可选）** | Windows 10 22H2（19045）或 Windows 11；BIOS 已开启 CPU 硬件虚拟化，并启用「Windows 虚拟机监控程序平台」 | macOS 14 Sonoma 及以上 |
| **配套路由器（可选）** | Cudy TR3000（Guardline 系统） | 同左 |

> [!IMPORTANT]
> 系统版本不满足 Cage 要求时，Cage 页面会直接提示「系统版本不支持」，**面板的其它功能完全不受影响**。Windows 未启用虚拟机监控程序平台时，面板会给出一键启用命令（执行后需重启电脑）。

---

## 🚀 快速上手

### 1. 安装

<details open>
<summary><b>🖥️ Windows</b></summary>

1. 双击 `Guardline-Status-v3.4.8-Setup.exe`，按向导完成安装（默认装在当前用户目录，无需管理员权限）。
2. 如果弹出蓝色窗口「Windows 已保护你的电脑」：点「**更多信息**」→「**仍要运行**」。这是因为安装包没有购买商业代码签名证书，同一台电脑只需放行一次。
3. 如被杀毒软件拦截，选择「允许 / 信任」即可。
4. **升级不用卸载旧版**：直接运行新安装包覆盖，设备记录、配置和流量数据全部保留。

批量部署可用静默安装：`Guardline-Status-v3.4.8-Setup.exe --silent`

</details>

<details open>
<summary><b>🍎 macOS</b></summary>

1. 双击 `.dmg`，把 **Guardline Status** 拖进「应用程序」文件夹。
2. 第一次打开如果被系统拦截：
   - **macOS 14 及更早**：在「应用程序」里按住 `Control` 点按图标 →「打开」→ 再点「打开」。
   - **macOS 15 及更新**：先双击一次，然后到「系统设置 → 隐私与安全性」，拉到最下面点「**仍要打开**」。
   - **提示"已损坏，无法打开"**：打开「终端」执行下面这行命令，再重新打开即可：

     ```bash
     xattr -dr com.apple.quarantine "/Applications/Guardline Status.app"
     ```

</details>

### 2. 首次打开

1. 阅读《用户服务协议与隐私政策》，勾选后输入「**同意**」并确定（只需一次）。
2. 选择你的用法：
   - **有路由器**：先让电脑连上 TR3000（网线插 **LAN 口**，或连它发出的 Wi‑Fi），在登录窗口保持「普通模式」，输入设备密钥，点「立即登录」。左下角亮绿灯即连接成功。
   - **没有路由器**：直接关闭登录窗口，或点登录窗口底部的「环境空间 / Cage / 本机代理」进入。

> [!WARNING]
> 连着 Guardline 路由器时，请退出电脑上的其它 VPN / 加速器 / 本地代理软件，避免"代理叠代理"导致出口错乱。单机使用时则相反：面板会自动识别你电脑上已开启的代理端口（如 Clash、v2rayN、Surge 等）。

---

## 🧭 功能一览

### 🛡️ 路由器控制面板（连接 Guardline 路由器后可用）

<table>
<tr>
<td width="50%"><img src="docs/screenshots/topology.png" alt="信息面板" /><p align="center"><b>信息面板</b> · 全链路拓扑、硬件状态、双频热点与出口门禁</p></td>
<td width="50%"><img src="docs/screenshots/overview.png" alt="状态面板" /><p align="center"><b>状态面板</b> · 实时速率、出口 IP、联网方式与实时连接</p></td>
</tr>
<tr>
<td width="50%"><img src="docs/screenshots/bridge.png" alt="无线桥接" /><p align="center"><b>无线桥接</b> · 扫描连接上级 Wi‑Fi，30 秒防失联回滚</p></td>
<td width="50%"><img src="docs/screenshots/proxy.png" alt="代理节点" /><p align="center"><b>代理节点</b> · 并发测速，「设为出口」断电重启也保持</p></td>
</tr>
<tr>
<td width="50%"><img src="docs/screenshots/traffic.png" alt="流量统计" /><p align="center"><b>流量统计</b> · 代理 / 直连分流账单，6 级粒度，导出 CSV</p></td>
<td width="50%"><img src="docs/screenshots/devices.png" alt="终端设备" /><p align="center"><b>终端设备</b> · 中文备注、单机网速、一键禁网</p></td>
</tr>
</table>

- **出口安全门禁（Kill‑Switch）**：刚开机、切网或代理重启时先关闸，经自有签名源和多路公网探针确认出口一致后才放行，宁可短暂等待也不漏出真实宽带 IP。
- **无线桥接**：支持中文 / 隐藏 SSID；密码输错或 30 秒没拿到地址会自动恢复原配置；常用热点加密记忆，可开启自动回连。
- **双线热备**：网线和无线桥接可同时在线，主线断开自动切到热备线路。
- **固定出口节点**：在「住宅固定出口」中把节点「设为出口」，配置保存在路由器里；随时「恢复自动择优」。
- **流量账单**：区分代理流量、直连流量与总量，数据保存在本机，路由器重启不丢失。
- **系统配置**：多台路由器加密记忆一键切换、主备线路优先级、重验门禁、重启代理内核、安全重启设备。

### 💻 AI 环境工作台（单机即可使用）

<table>
<tr>
<td width="50%"><img src="docs/screenshots/env-aiview.png" alt="AI 仿真视角" /><p align="center"><b>AI 仿真视角</b> · 对比本机时间与 AI / 网页实际读到的环境</p></td>
<td width="50%"><img src="docs/screenshots/env-geo.png" alt="AI 虚拟定位" /><p align="center"><b>AI 虚拟定位</b> · 跟随出口城市，或锁定热门城市 / 自定义经纬度</p></td>
</tr>
<tr>
<td colspan="2"><img src="docs/screenshots/cage.png" alt="Cage 虚拟机" /><p align="center"><b>Cage</b> · 内置 Debian 13 虚拟机沙箱，在面板内一键启动</p></td>
</tr>
</table>

- **环境空间 · 自动跟随出口地区**：识别当前出口 IP 所在国家和城市（覆盖 206 个国家 / 地区），让独立浏览器、系统 Chrome、桌面 AI 客户端（Claude、Cursor、ChatGPT、Grok 等）和终端 CLI 使用一致的时区、语言和区域设置。切换不同国家的节点后 1～2 秒自动更新；退出面板即恢复本机原状，不影响电脑右下角的日常时间。大陆网站保持本机环境。
- **AI 虚拟定位**：四种模式——自动跟随出口城市（带会话级微抖动）、热门城市 / 自定义经纬度、拒绝定位（并阻止 Wi‑Fi 热点扫描）、关闭。
- **独立浏览器**：内置 **火狐 Firefox** 与 **指纹 Chromium** 两个隔离内核，也可改用本机的 Chrome、Edge、Brave、Safari 等或任意便携版浏览器；每个身份使用独立的浏览器数据目录。
- **账号归档**：把当前账号环境暂存为身份，一键切换；支持加密导出 `.glid` 文件（PBKDF2 + AES‑256‑GCM），换电脑后输入口令即可还原。
- **出口检测**：一键打开多家 IP 质量 / 路由 / DNS / WebRTC 泄露检测站点，并实测核心服务连通性。
- **代理调配**：自动扫描本机常见代理端口，也可手动指定任意 HTTP / SOCKS5 地址或走 TUN 直通，环境空间与 Cage 共用。
- **Cage 虚拟机**：自带 Cage 引擎与 QEMU，无需另装 Docker 或虚拟机软件。启动后在完全隔离的 Debian 13 中运行 Claude Code、Codex、沙箱浏览器、网页版代码编辑器和 Linux 桌面；按电脑配置自动分配 CPU / 内存，也可手动调整；支持面板内全屏、独立窗口和在线检查更新。
- **本机代理**：内置 Mihomo 内核，可导入订阅、测速、切换模式，开启系统代理或 TUN。
- **桌面悬浮窗**：一个置顶小窗，随时查看当前生效的仿真时区与守护状态。

### 🎨 通用

- 🙈 **隐私打码**：点右上角小眼睛，全界面公网 / 内网 IP、MAC 地址立即打码，截图分享更安心。
- 🌙 **深色 / 浅色主题**、多种强调色、`A-` / `A+` 字号缩放，高分屏自适应。
- 📌 窗口置顶、关闭到托盘后台常驻；🖥️ 远程协助页可一键唤起 ToDesk / 向日葵。

<details>
<summary><b>浅色主题预览</b></summary>
<br />
<img src="docs/screenshots/overview-light.png" alt="浅色主题" />
</details>

---

## ❓ 常见问题

<details>
<summary><b>没有 Guardline 路由器能用吗？</b></summary>

可以。关闭登录窗口即可单机使用环境空间、AI 虚拟定位、独立浏览器、Cage 与本机代理。面板会自动识别你电脑上已开启的代理端口，也可以在「环境空间 → 代理调配」里手动指定。
</details>

<details>
<summary><b>换了别的国家的节点，环境会跟着变吗？</b></summary>

会。开启「后台自动跟随 IP 时区与系统指纹」后，面板会在 1～2 秒内识别新的出口国家与城市，并同步时区、语言和虚拟定位坐标，不需要手动修改。出口在中国大陆或尚未检测到海外出口时，保持本机原有环境。
</details>

<details>
<summary><b>Cage 页面提示"系统版本不支持"或"需开启 Windows 虚拟化"？</b></summary>

- **系统版本不支持**：Cage 需要 Windows 10 22H2 / Windows 11，或 macOS 14 及以上。升级系统后即可使用，面板其它功能不受影响。
- **需开启 Windows 虚拟化**：点 Cage 页的「使用说明」，复制命令在管理员 PowerShell 中执行并重启电脑。如果仍不行，请在电脑 BIOS 中开启 CPU 虚拟化（Intel VT‑x / AMD‑V）。
</details>

<details>
<summary><b>Mac 上为什么独立浏览器用的是火狐？</b></summary>

内置的指纹 Chromium 需要 macOS 13 及以上。在 macOS 10.15～12 上，面板会自动改用同样内置的火狐 Firefox 内核，功能照常可用。
</details>

<details>
<summary><b>登录路由器时连不上 / 提示超时？</b></summary>

1. 确认电脑连的是 **TR3000 的 LAN 口或它发出的 Wi‑Fi**，而不是光猫原来的 Wi‑Fi。
2. 退出电脑上的其它 VPN / 代理软件后再试。
3. 默认网关地址为 `192.168.88.1`、端口 `22`；如果改过路由器网段，请填写修改后的地址。
</details>

<details>
<summary><b>无线桥接时密码输错了，路由器会失联吗？</b></summary>

不会。连接新热点前会先保存当前配置，30 秒内没连上会自动恢复原状，重新输入正确密码即可。
</details>

<details>
<summary><b>"设为出口"的节点，断电重启后还在吗？</b></summary>

在。选择保存在路由器里，重启代理、断网恢复或拔电重启后都会自动选回；节点临时故障时会先借用其它可用节点保证不断网。想改回自动，打开该节点点「恢复自动择优」。如提示路由器版本过旧，请先运行「Guardline 一键升级」工具。
</details>

<details>
<summary><b>为什么刚开机或刚切网时，前十几秒打不开海外网页？</b></summary>

这是出口安全门禁在工作：先关闸，确认出口 IP 与预期一致后自动放行，通常十几到几十秒。期间不会有任何流量用真实宽带 IP 发出。
</details>

<details>
<summary><b>覆盖安装新版会丢数据吗？截图怎么避免泄露 IP？</b></summary>

- 不会丢。程序和数据分开存放，覆盖安装会自动继承配置、设备备注和流量账单。
- 截图前点右上角的小眼睛开启隐私打码，IP 和 MAC 地址都会被遮住，复制出的体检报告也会自动脱敏。
</details>

<details>
<summary><b>本机数据存在哪里？如何卸载？</b></summary>

| 系统 | 程序位置 | 个人数据 | 卸载 |
| :--- | :--- | :--- | :--- |
| Windows | `%LOCALAPPDATA%\Programs\RouterPanel\` | `%APPDATA%\RouterPanel\` | 「设置 → 应用 → 已安装的应用」中卸载 Guardline Status |
| macOS | `/Applications/Guardline Status.app` | `~/Library/Application Support/RouterPanel/` | 将应用拖入废纸篓 |

如需彻底清除，再手动删除「个人数据」目录。保存的密码使用本机硬件密钥加密（Windows DPAPI / macOS 硬件 UUID 派生密钥），拷到别的电脑上无法解密。
</details>

---

## 📝 更新日志

<details open>
<summary><b>v3.4.8</b>（Windows & macOS 同步）</summary>

- **新增「环境空间」**：按出口 IP 自动对齐 206 个国家 / 地区的时区、语言与区域环境；新增「AI 仿真视角」与桌面悬浮窗。
- **新增 AI 虚拟定位**：跟随出口城市 / 热门城市与自定义经纬度 / 拒绝定位 / 关闭。
- **内置双隔离浏览器内核**：火狐 Firefox 与指纹 Chromium 免下载开箱即用，并支持 14+ 种浏览器内核自选。
- **新增 Cage 虚拟机沙箱**：内置 Debian 13 工作台，支持硬件资源自适应与手动调配、面板内全屏、在线检查更新。
- **单机模式**：没有路由器也能使用，侧边栏自动收起路由器菜单，支持代理端口自动发现与手动调配。
- **兼容性**：旧版 macOS 自动改用火狐内核；系统版本不满足 Cage 要求时给出明确提示。
- 「账号中心」并入「环境空间 → 账号归档」。

</details>

<details>
<summary><b>v3.4.0 ～ v3.4.7</b></summary>

- v3.4.7：账号卡片改版，余量后台无感更新，页面不再闪动。
- v3.4.6：修复免费账号被误判为"需重新登录"。
- v3.4.5：修复账号页面周期性闪动，新增订阅等级标识。
- v3.4.4：「更新订阅」改为仅管理员可用。
- v3.4.3：修复部分安全软件环境下首次签署协议无响应。
- v3.4.2：修复跨节点系列更换订阅时的预检误报，优化设备维护栏排版。
- v3.4.1：修复调整侧边栏顺序后菜单点击无响应。
- v3.4.0：macOS Universal2 原生双架构；节点「设为出口」持久化；内置离线 WebView2；环境防冲突保护。

</details>

---

## 📄 许可证

本项目文档与公开组件采用 [MIT License](LICENSE) 授权 © 2014-y。

<div align="center">

**觉得好用的话，欢迎点亮右上角的 ⭐ Star**

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:f23d0f,55:ff7a33,100:ffc93c&height=100&section=footer" width="100%" />

</div>
