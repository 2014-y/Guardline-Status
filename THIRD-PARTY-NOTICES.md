# 第三方组件声明

Guardline Status 自身的源码以 [MIT License](LICENSE) 授权。下列组件归各自作者所有，按其原有许可使用。

## 源码中包含的内容

| 组件 | 用途 | 许可 |
| :--- | :--- | :--- |
| [CCBaga](https://github.com/liseami/CCBaga) | `panel/isolation_data.py` 中的 Claude Code 命令行管理脚本，以及据其修改的语言与区域设置脚本 | MIT |
| [Lobe Icons](https://github.com/lobehub/lobe-icons) | AI 软件图标 | MIT |
| [Unicode CLDR](https://cldr.unicode.org/) | Windows 与 IANA 时区对照数据 | [Unicode License V3](licenses/Unicode-3.0.txt) |
| [Inter](https://github.com/rsms/inter)、[JetBrains Mono](https://github.com/JetBrains/JetBrainsMono)、[ZCOOL KuaiLe](https://github.com/googlefonts/zcool-kuaile) | 界面字体 | [SIL OFL 1.1](licenses/OFL-1.1.txt) |

## 仅随安装包提供的组件

| 组件 | 用途 | 许可 |
| :--- | :--- | :--- |
| [Claude Cage](https://github.com/Lee-xeo/Claude-Cage) | Guardline 虚拟机的底层引擎，已修改 | MIT |
| [fingerprint-chromium](https://github.com/adryfish/fingerprint-chromium) | 独立浏览器（Chromium） | BSD-3-Clause |
| [Firefox](https://www.mozilla.org/firefox/) | 独立浏览器（Firefox） | MPL-2.0 |
| [certifi](https://github.com/certifi/python-certifi) | Mozilla 根证书列表，未修改 | MPL-2.0 |
| [mihomo](https://github.com/MetaCubeX/mihomo) | 本机代理内核，未修改，以独立进程运行 | GPL-3.0，见 [说明](panel/mihomo-LICENSE.txt) |
| [Microsoft Edge WebView2](https://developer.microsoft.com/microsoft-edge/webview2/) | 界面显示组件 | Microsoft 软件许可条款 |

Claude 与 Claude Code 是 Anthropic 的产品，其他产品名称与图标归各自权利人所有。Guardline Status 与上述公司及项目没有隶属关系。

## MIT License

适用于 CCBaga、Lobe Icons 与 Claude Cage。

```text
Copyright (c) 2026 CCBaga contributors
Copyright (c) 2023 LobeHub
Copyright (c) 2026 Sylvain Zimmer
Copyright (c) 2026 Claude Cage contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
