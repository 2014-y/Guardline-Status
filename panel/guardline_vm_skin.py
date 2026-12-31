"""工作台外观：把虚拟机工作台的样式、图标、名字换成面板自己的，并让面板直接调用里面的功能。

只在画面这一层叠加，不改虚拟机程序本身。
"""
from __future__ import annotations

import json
import time

VM_NAME = "Guardline 虚拟机"

_ICON = "data:image/png;base64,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"

_CSS = r"""
:root{
  --radius-xs:5px!important;--radius-sm:7px!important;--radius-md:8px!important;--radius-lg:12px!important;--radius-xl:14px!important;
  --ui-font-family:Inter,'PingFang SC','Hiragino Sans GB','Noto Sans SC','Microsoft YaHei UI','Microsoft YaHei',sans-serif!important;
  --shadow-xs:none!important;--shadow-sm:none!important;--shadow-md:none!important;
  --workbench-header-height:44px!important;--s-radius:14px!important;--s-control:34px!important;
}
/* 图标和更新入口 */
img[src*="/assets/logo-"],img[src$="/cage.png"],img[src$="/cage.svg"]{content:url("@@ICONURL@@")!important;border-radius:22%!important;background:none!important;box-shadow:none!important}
.app-update-button,a[href*="Claude-Cage"],a[href*="Lee-xeo"]{display:none!important}

/* 底色和整体排版：底色与面板一致，内容分成一块块圆角卡片 */
body,.client-shell,.client-stage,.client-workbench,.app{background:var(--toolbar)!important}
.workbench-shell{gap:12px!important;padding:0!important;box-sizing:border-box}
.ssh-sidebar{margin-right:12px}
.workspace-sidebar,.workbench-main,.settings-sidebar,.settings-main{
  background-color:var(--gl-card)!important;
  background-image:linear-gradient(var(--gl-sheen),transparent 130px)!important;
  border:1px solid var(--line)!important;border-radius:14px!important;overflow:hidden
}
.workspace-sidebar-stack{border:0!important;background:none!important}
.workbench-main .workspace,.workbench-main .welcome,.management-page,.management-page>*{background-color:transparent!important}
.workspace-sidebar{padding:0 10px!important}
.sidebar-resize-handle{opacity:0}

/* 面板顶部已经有这些入口，里面不再重复一份 */
html.gl-embed .workspace-sidebar:not(.plugin-sidebar)>.sidebar-top,
html.gl-embed .workspace-sidebar:not(.plugin-sidebar)>.sidebar-navigation,
html.gl-embed .workspace-sidebar:not(.plugin-sidebar)>.sidebar-bottom{display:none!important}
html.gl-embed:not([data-gl-view=terminal]) .workspace-sidebar-stack:not(:has(.plugin-sidebar:not([inert]))),
html.gl-embed .sidebar-resize-handle{display:none!important}
html.gl-embed .workspace-sidebar-stack{width:264px!important;flex:none}
html.gl-embed .workspace-sidebar-stack>.workspace-sidebar{width:100%!important;min-width:0!important;box-sizing:border-box}
html:is(.gl-embed,.gl-float) .status-bar{position:fixed!important;left:0;right:0;bottom:0;height:0!important;min-height:0!important;padding:0!important;border:0!important;overflow:visible!important;visibility:hidden;pointer-events:none}
html:is(.gl-embed,.gl-float):not(.gl-sound,.gl-opening) .status-feedback.transient{visibility:visible;display:flex!important;position:fixed!important;left:12px;right:12px;bottom:14px!important;width:fit-content;max-width:calc(100% - 24px)!important;margin:0 auto;padding:7px 12px;white-space:normal;background:var(--paper);border:1px solid var(--line);border-radius:8px}
#gl-wait{position:fixed;inset:0;z-index:30;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;padding:24px;background:var(--gl-card,var(--paper));color:var(--ink);text-align:center;font-size:14px}
html.gl-float #gl-wait{top:48px}
#gl-wait b{font-size:17px;font-weight:600}
#gl-wait span{max-width:520px;line-height:1.6;opacity:.72;overflow-wrap:anywhere}
#gl-wait i{width:26px;height:26px;border-radius:50%;border:3px solid var(--gl-line2,var(--line));border-top-color:#3b82f6;animation:gl-spin .9s linear infinite}
#gl-wait div{display:flex;gap:10px;margin-top:4px}
#gl-wait button{height:36px;padding:0 20px;border-radius:9px;border:1px solid var(--line);background:none;color:inherit;font:inherit;cursor:pointer}
#gl-wait button:first-child{background:#3b82f6;border-color:#3b82f6;color:#fff}
@keyframes gl-spin{to{transform:rotate(360deg)}}
html:is(.gl-embed,.gl-float).gl-sound .status-bar{display:block!important;visibility:visible;pointer-events:auto;position:fixed!important;left:auto;bottom:auto;overflow:visible;top:10px;right:14px;z-index:40;width:auto!important;height:auto!important;min-height:0!important;padding:10px 12px!important;background:var(--paper)!important;border:1px solid var(--line)!important;border-radius:12px;box-shadow:var(--shadow-md)}
html.gl-float.gl-sound .status-bar{top:56px}
html.gl-sound .status-bar>:not(.audio-controls){display:none!important}
html.gl-sound .audio-controls{flex-direction:column-reverse;gap:8px}
html.gl-sound .audio-volume-panel{position:static!important;transform:none!important;border:0!important;box-shadow:none!important;background:none!important;padding:0!important}
html.gl-embed .settings-page>.settings-sidebar{display:none!important}
html.gl-embed .home-floating-chrome{display:none!important}

/* 分离成单独窗口时，顶上的一条标签 */
#gl-float{display:none}
.browser-tab [role=tab]:focus-visible{outline-offset:-3px!important;border-radius:8px}
html.gl-float #gl-float{position:fixed;inset:0 0 auto 0;z-index:30;height:48px;box-sizing:border-box;padding:0 12px;display:flex;align-items:center;gap:4px;background:var(--toolbar);border-bottom:1px solid var(--line);user-select:none}
html.gl-float .client-shell,html.gl-float :is(.app,.account-gate,.boot-screen):not(.client-shell *){height:calc(100vh - 48px)!important}
html.gl-float body{padding-top:48px!important;box-sizing:border-box}
#gl-float button{height:32px;padding:0 12px;border:0;border-radius:9px;background:none;color:var(--gl-text2);font:500 13px/32px inherit;font-family:inherit;white-space:nowrap;cursor:pointer}
#gl-float button:hover:not(:disabled){background:var(--gl-hover);color:var(--ink)}
#gl-float button:disabled{opacity:.45;cursor:default}
#gl-float button.on{background:var(--gl-active);color:var(--ink)}
#gl-float i{flex:1}
#gl-float .gl-dock{border:1px solid var(--line);line-height:30px}

/* 列表行和选中状态：同面板左侧菜单 */
.sidebar-link,.settings-sidebar nav button,.settings-nav-group button,.project-disclosure,.sidebar-session,.account-menu button,.menu button{
  border-radius:9px!important;font-weight:500!important}
.sidebar-link,.settings-nav-group button{
  min-height:36px!important;height:36px;padding:0 10px 0 6px!important;gap:10px!important;font-size:14px!important;color:var(--gl-text2)!important}
.sidebar-link>svg:first-child,.settings-nav-group button>svg:first-child{
  box-sizing:border-box;width:26px!important;height:26px!important;padding:5px;border-radius:7px;color:var(--gl-text3)!important;flex:none}
.sidebar-link:hover:not(:disabled),.settings-nav-group button:hover{background:var(--gl-hover)!important;color:var(--ink)!important}
.sidebar-link.selected,.settings-nav-group button.selected{background:var(--gl-active)!important;color:var(--ink)!important;box-shadow:none!important}
.sidebar-link.selected>svg:first-child,.settings-nav-group button.selected>svg:first-child{background:var(--accent)!important;color:var(--accent-ink)!important}
.sidebar-link.selected:before,.settings-nav-group button.selected:before,.settings-nav-group button:before{display:none!important}
.sidebar-section-heading{min-height:44px!important;padding:0 2px 0 8px!important;margin:0!important;color:var(--ink)!important;font-size:14px!important;font-weight:600!important;letter-spacing:0!important}
.sidebar-section-heading>span:first-child{font-weight:600!important;color:var(--ink)!important}
.sidebar-project{border:1px solid var(--line);border-radius:10px;background:var(--chrome-dark);margin-bottom:8px;overflow:hidden}
.project-heading{background:none!important;min-height:38px!important}
.sidebar-tab,.sidebar-tab.active{border-radius:8px!important}
.sidebar-tab.active{background:var(--gl-active)!important;font-weight:500!important}
.sidebar-tab.active svg:first-child{color:var(--accent)!important}
.settings-sidebar{padding:14px 10px!important;width:212px!important}
.settings-sidebar h1,.settings-sidebar h2{font-size:16px!important;font-weight:600!important;padding:0 8px!important;margin:2px 0 10px!important;letter-spacing:0!important}
.settings-nav-divider,.sidebar-nav-divider{background:var(--line)!important;margin:8px 8px!important;height:1px;border:0!important}

/* 设置页：两块卡片并排，内容占满，不留大片空白 */
.settings-page{padding:0!important;gap:12px!important;background:var(--toolbar)!important;box-sizing:border-box;--s-content:920px!important;--s-gutter:22px!important}
.settings-content{padding:18px 22px 24px!important}
.settings-content h1,.settings-content h2,.section-title h2,.section-title h3{font-size:16px!important;font-weight:600!important;letter-spacing:0!important}
.settings-card,.choice,.shortcut-list,.appearance-card,.account-card,.claude-account-card{
  background:var(--chrome-dark)!important;border:1px solid var(--line)!important;border-radius:10px!important;box-shadow:none!important}
.settings-row{min-height:52px!important;padding:10px 14px!important;border-color:var(--line)!important}
.settings-row-copy{min-width:128px}
.settings-row-copy>:first-child,.settings-row-copy strong{font-weight:500!important}

/* 按钮、输入框、分段按钮 */
button.primary,button.primary-button{background:var(--accent)!important;color:var(--accent-ink)!important;border-color:transparent!important;font-weight:500!important;box-shadow:none!important;border-radius:7px!important}
button.primary:hover:not(:disabled),button.primary-button:hover:not(:disabled){box-shadow:none!important;filter:brightness(1.07)}
.quiet-button,.secondary-button,.text-button,.danger-button{border-radius:7px!important;font-weight:500!important}
.quiet-button,.secondary-button{background:var(--chrome-dark)!important;border:1px solid var(--line)!important;color:var(--ink)!important;box-shadow:none!important}
.quiet-button:hover:not(:disabled),.secondary-button:hover:not(:disabled){background:var(--gl-blockh)!important}
.icon-button{border-radius:8px!important}
.icon-button:hover:not(:disabled){background:var(--gl-hover)!important}
.settings-page input:not([type=checkbox]):not([type=radio]):not([type=range]):not([type=color]),.settings-page select,.settings-page textarea,.inline-select-trigger,.modal input:not([type=checkbox]):not([type=radio]):not([type=range]),.modal select,.account-entry input,.plugin-search,.address-bar{
  background-color:var(--input)!important;border-color:var(--line)!important;border-radius:8px!important;box-shadow:none!important}
.settings-segmented{background:var(--input)!important;border:1px solid var(--line)!important;border-radius:8px!important;padding:2px!important}
.settings-segmented button{border-radius:6px!important}
input:focus-visible,select:focus-visible,textarea:focus-visible,.inline-select-trigger:focus-visible{outline:none!important;border-color:var(--accent)!important}

/* 弹窗和菜单 */
.modal{background:var(--gl-card)!important;border:1px solid var(--gl-line2)!important;border-radius:14px!important;box-shadow:0 24px 64px rgba(0,0,0,.45)!important}
.modal h2{font-size:16px!important;font-weight:600!important;letter-spacing:0!important}
.modal-footer{background:none!important}
.modal-scrim{-webkit-backdrop-filter:none!important;backdrop-filter:none!important;background:rgba(0,0,0,.5)!important}
.menu,.account-menu,.browser-more-menu,.inline-select-menu{background:var(--gl-card)!important;border:1px solid var(--gl-line2)!important;border-radius:10px!important;box-shadow:0 14px 40px rgba(0,0,0,.35)!important}

/* 首页 */
.welcome-logo{width:60px!important;height:60px!important}
.welcome h1,.welcome-status h1,.welcome-content h1{font-size:20px!important;font-weight:600!important;letter-spacing:0!important}
.welcome-logo{display:none!important}
.environment-summary .environment-shield-badge.environment-shield-badge{background:url("@@ICONURL@@") center/100% 100% no-repeat!important;border:0!important;box-shadow:none!important;border-radius:22%!important}
.environment-summary .environment-shield-badge.environment-shield-badge>*{visibility:hidden!important}
.start-project-box{border-radius:12px!important;background:var(--chrome-dark)!important;border:1px solid var(--line)!important;box-shadow:none!important}
.environment-summary{background:none!important;border:0!important;box-shadow:none!important;overflow:visible!important}
.environment-shield-badge{background:var(--gl-soft)!important;color:var(--accent)!important;border:0!important;border-radius:9px!important}
.environment-shield-badge svg{color:var(--accent)!important}

/* 管理页（账号、插件、组网） */
.management-page>header,.management-toolbar,.management-header{border-color:var(--line)!important;background:none!important}

/* 插件：标题、说明、卡片分开，和面板一样 */
.plugin-market,.plugin-page{max-width:none!important;padding:18px 20px 24px!important;gap:16px!important}
.plugin-market-head{background:var(--chrome-dark);border:1px solid var(--line);border-radius:12px;padding:16px 18px;align-items:center!important}
.plugin-market-head h2,.plugin-hero-name h2{font-size:16px!important;font-weight:600!important;letter-spacing:0!important}
.plugin-market-head p,.plugin-hero-text>p{font-size:13px!important;line-height:1.6!important;margin-top:4px!important;color:var(--gl-text2)!important}
.plugin-market-tools>button{height:34px!important;min-height:34px!important}
.plugin-market-section{background:var(--chrome-dark);border:1px solid var(--line);border-radius:12px;padding:14px 18px 18px;gap:12px!important}
.plugin-market-section h3{font-size:14px!important;font-weight:600!important}
.plugin-market-section>*{border-bottom:0!important}
.plugin-hero{background:var(--chrome-dark);border:1px solid var(--line);border-radius:12px;padding:18px;gap:18px!important}
.plugin-card,.plugin-draft-card,.plugin-grants{background:var(--chrome-dark)!important;border:1px solid var(--line)!important;border-radius:12px!important;box-shadow:none!important}
.plugin-market-section .plugin-card{background:var(--gl-card)!important}
.plugin-page-aside{border-left:0!important;background:var(--chrome-dark);border:1px solid var(--line)!important;border-radius:12px;padding:16px!important}
.plugin-page-body{gap:16px!important}
.plugin-market-entry,.plugin-row{background:var(--chrome-dark)!important;border:1px solid var(--line)!important;border-radius:10px!important;margin-bottom:8px!important}
.plugin-market-entry.selected,.plugin-row.selected{background:var(--gl-active)!important;border-color:var(--gl-line2)!important}
.plugin-market-entry-icon{background:var(--gl-soft)!important;color:var(--accent)!important;border:0!important;border-radius:9px!important}
.plugin-market-entry strong,.plugin-row-title strong{font-size:13px!important;font-weight:600!important}
.plugin-market-entry small,.plugin-row-description{font-size:12px!important}
.plugin-tabs{gap:4px!important;border:1px solid var(--line)!important;border-radius:9px;background:var(--input);padding:2px;align-self:flex-start}
.plugin-tabs button{height:28px!important;min-height:28px!important;padding:0 12px!important;border-radius:7px!important;font-size:12px!important}
.plugin-tabs button[aria-selected="true"]{background:var(--gl-active)!important}
.plugin-tabs button[aria-selected="true"]::after{display:none!important}
.plugin-empty{min-height:180px;border:0!important}

.plugin-hero .plugin-icon{width:60px!important;height:60px!important;border-radius:14px!important;font-size:20px!important}
.plugin-row::before,.plugin-row.selected::before{display:none!important}
.plugin-tool-list,.plugin-tool-list>*{background:var(--chrome-dark)!important;border-color:var(--line)!important;border-radius:12px!important}

/* 远程主机：每台一张卡片 */
.ssh-sidebar-body>button,.ssh-sidebar-body>.quiet-button{width:100%;margin:0 0 10px!important;height:34px!important;border-radius:9px!important;justify-content:center}
.ssh-sidebar .ssh-sidebar-body{padding:0 2px 14px!important}
.ssh-list-heading{margin:8px 0 10px!important;padding:0 0 0 4px!important}
.ssh-list-heading>span{font-size:16px!important;font-weight:600!important;color:var(--ink)!important}
.ssh-host-item,.ssh-empty{background:var(--chrome-dark)!important;border:1px solid var(--line)!important;border-radius:12px!important;margin:0 0 8px!important}
.ssh-host-item.is-selected{background:var(--gl-active)!important;border-color:var(--gl-line2)!important}
.ssh-host-row{background:none!important;min-height:54px!important;padding:8px 12px!important}
.ssh-host-row.selected::before{display:none!important}
.ssh-host-row>svg:first-child{width:18px;height:18px;padding:8px;box-sizing:content-box;border-radius:9px;background:var(--gl-soft);color:var(--accent)}
.ssh-host-row strong{font-size:14px!important;font-weight:600!important}
.ssh-host-row small{font-size:12px!important}
.ssh-empty{padding:26px 16px 16px!important;gap:14px!important;text-align:center}
.ssh-empty p{font-size:14px!important;font-weight:600;color:var(--ink)!important}
.ssh-empty button{background:var(--accent)!important;color:var(--accent-ink)!important;border-color:transparent!important;height:36px!important;border-radius:9px!important;font-weight:500!important}
.ssh-local-action,.ssh-help{border:0!important;margin:0 0 10px!important;padding:0 4px!important;font-size:12px!important;color:var(--gl-text2)!important}
.ssh-sidebar-body button.quiet-button,.ssh-local-action button{height:34px!important;border-radius:9px!important}
.remote-host-form label{font-size:13px!important;font-weight:500!important}
.remote-host-form input,.ssh-host-actions input{background:var(--input)!important;border-color:var(--line)!important;border-radius:9px!important}

/* 账号页：终端命令是给高手看的，不显示 */
.claude-profile-command{display:none!important}
/* 首次安装向导：一张卡片放一步，步骤用圆点 */
html.gl-embed .initialization-brand{display:none!important}
.initialization{background:var(--toolbar)!important}
.initialization-content{width:min(820px,calc(100% - 48px))!important;margin:24px auto 32px!important;padding:24px 28px!important;box-sizing:border-box;background:var(--gl-card);border:1px solid var(--line);border-radius:14px}
.initialization-steps{margin:0 0 22px!important;padding:0 0 18px!important;border-bottom:1px solid var(--line);font-size:13px!important}
.initialization-steps [aria-current]>span{background:var(--accent)!important;color:var(--accent-ink)!important;border-color:transparent!important;box-shadow:none!important}
.initialization h1{font-size:20px!important;font-weight:600!important;letter-spacing:0!important;margin:0 0 6px!important}
.initialization-title{margin-bottom:18px!important}
.initialization-title>p,.initialization .field-help,.initialization-storage>p{font-size:13px!important;color:var(--gl-text2)!important}
.initialization-storage,.initialization .environment-storage,.initialization-notice,.initialization .guest-system-picker{background:var(--chrome-dark)!important;border:1px solid var(--line)!important;border-radius:12px!important;padding:16px 18px!important;margin:0 0 12px!important}
.initialization-storage>label{font-size:14px!important;font-weight:600!important}
.initialization-directory-control input{background:var(--input)!important;min-height:38px!important;border-radius:9px!important}
.initialization-actions{margin-top:18px!important;padding-top:18px!important}
.initialization-actions button{min-height:38px!important;border-radius:9px!important}
.initialization-actions .primary{padding:0 24px!important}

/* 出错页 */
#root>main[style]{max-width:460px;margin:13vh auto 0;padding:26px 28px!important;background:var(--gl-card);border:1px solid var(--line);border-radius:14px;text-align:center}
#root>main[style] h2{font-size:16px;font-weight:600;margin:0 0 8px}
#root>main[style] p{font-size:13px;line-height:1.7;color:var(--gl-text2);margin:0 0 18px}
#root>main[style]>*:not(h2):not(p):not(.primary-button){display:none!important}
#root>main[style]>.primary-button{height:38px;padding:0 22px;border-radius:9px}

/* 底部状态栏 */
.status-bar{background:none!important;border-top:1px solid var(--line)!important;color:var(--gl-text2)!important;min-height:34px!important}

/* 登录和注册 */
.account-gate{background:var(--toolbar)!important;background-image:linear-gradient(var(--gl-soft),transparent 190px)!important}
.account-entry{background:var(--gl-card)!important;border:1px solid var(--line)!important;border-radius:14px!important;box-shadow:none!important}
.account-entry h1{font-size:20px!important;font-weight:600!important;letter-spacing:0!important}
.account-entry .primary{height:38px!important}
.account-brand{font-size:16px!important;font-weight:600!important}
html.gl-embed .account-gate-header .account-brand{visibility:hidden}
html.gl-embed .account-gate>.text-button,html.gl-embed .account-quit{display:none!important}

/* 滚动条 */
*::-webkit-scrollbar{width:7px;height:7px}
*::-webkit-scrollbar-thumb{background:var(--gl-line2);border-radius:99px}
*::-webkit-scrollbar-track{background:transparent}
"""

# 原文 → 小白能看懂的说法（整句完全一致才替换）
_WORDS = {
    "个启用调度": "个参与自动切换",
    "均衡分配": "自动切换：均衡分配",
    "顺序优先": "自动切换：顺序优先",
    "按列表顺序优先": "按顺序使用，额度用尽后切换至下一个",
    "重新授权 Code": "重新登录",
    "授权 Code": "登录",
    "暂无读数": "暂无数据",
    "尚未查询额度": "尚未查询额度",
    "登录后可查询额度": "登录后可查看剩余额度",
    "参与自动分配": "参与自动切换",
    "系统与存储": "存储位置",
    "网络代理": "网络",
    "安装与检查": "安装",
    "为 Cage 准备独立环境": "配置虚拟机",
    "存储目录": "数据存储位置",
    "系统镜像、下载缓存和虚拟磁盘保存在这里。已填入默认目录，不需要更换磁盘时可直接保留；也可以选择其他本地磁盘上的专用空文件夹。": "至少预留 20 GB，系统盘空间不足时请选择其他磁盘的空文件夹。",
    "这是 Cage 的环境数据目录。更新、重装或卸载应用会保留这里的数据；请勿手动删除。": "更新或重装面板不影响此数据，请勿手动删除。",
    "客机名称与初始设备配置": "高级选项（建议保持默认）",
    "日志与诊断": "查看日志",
    "Cage 会在这台电脑里创建一套独立的 Debian 系统，供终端、浏览器和编辑器使用。不需要更换磁盘时，可以保留默认存储位置。": "将在本机安装独立的虚拟运行环境，与现有系统互不影响。建议保持默认设置并继续。",
    "Cage 会用内置代理独立接管环境网络，不影响主机其他软件。直接用单个节点，或通过「中转代理 + 出口节点」连接住宅 IP 都可以。": "联网方式已由面板自动配置，不影响本机其他软件，请点“开始安装”。",
    "Cage 会自动下载系统、安装工具，再引导你完成授权。需要你操作时会显示具体步骤；中断后可以继续原任务。": "安装将自动进行，约需数分钟；中断后可继续安装。",
    "系统镜像遵循主机代理设置。下载失败时，可在操作详情中查看当前文件和重试记录。客机内的联网请求使用 Cage 代理。": "下载失败时将自动重试。",
    "安装已停止，已有下载和磁盘会保留。点击「继续安装」接着完成。": "安装已停止，已下载内容已保留，点“继续安装”恢复。",
    "已经所选代理依次测量各软件源的下载速度。国内直连时国内镜像通常更快；出口在海外时官方 CDN 更快。": "测速已完成，建议选择标记为“推荐”的下载源。",
    "安装前，选择 Debian 软件源": "选择下载源",
    "使用所选软件源并开始安装": "开始安装",
    "下一步：配置代理": "下一步",
    "启动并检测": "启动",
    "启动环境并重新检测": "启动并检查",
    "重启环境并重新检测": "重启并检查",
    "请先导入节点并应用代理，即可开始安装": "网络未就绪，请返回面板点“重新连接”",
    "请选择节点并点击「应用代理」，即可开始安装": "网络未就绪，请返回面板点“重新连接”",
    "系统、开发组件和网络检查均已完成，可以进入工作台开始使用。": "安装完成，可以开始使用。",
    "系统已经装好，无需重新安装。按下方指引完成检查，就能进入工作台。": "系统已安装，请按以下提示完成检查。",
    "正在准备客机环境…": "正在准备…",
    "正在启动并检查环境…": "正在启动…",
    "正在检查代理出口和环境隔离…": "正在检查网络…",
    "正在经所选代理测量 Debian 软件源的下载速度，最多约 20 秒…": "正在测试下载速度，最长约 20 秒…",
    "只连接 SSH 主机": "只连接远程服务器",
    "连接此主机": "连接",
    "移除连接": "移除",
    "标识符": "编号",
    "授权与权限": "权限",
    "手动安装": "手动安装",
    "工作台显示遇到异常": "画面显示异常",
    "后台任务仍可继续运行。可以导出诊断包，再重新加载界面。": "后台任务不受影响，点下方按钮重新加载画面。",
    "重新加载界面": "重新打开",
    "已保存的主机": "已保存的服务器",
    "还没有远程主机": "暂无服务器",
    "添加主机": "添加服务器",
    "添加远程主机": "添加服务器",
    "保存主机": "保存",
    "主机名称": "名称",
    "SSH 端口": "端口",
    "SSH 用户名": "用户名",
    "SSH 登录方式": "登录方式",
    "本机密钥文件": "密钥文件",
    "本机私钥文件": "密钥文件路径",
    "远程系统": "服务器系统",
    "导入本机 SSH 配置": "从本机导入",
    "云端安装路径": "高级选项",
    "云端连接就绪后再切换工作台。": "连接成功后，将自动切换至该服务器。",
    "填写绝对路径。密钥留在本机，不上传到云端。": "请填写完整路径。密钥仅保存在本机，不会上传。",
    "cage": "例如 root",
    "来自社区插件仓库。安装前请查看插件声明的权限，只安装你信任的插件。": "扩展 Claude 的功能。安装前请查看所需权限，仅安装可信插件。",
    "待审核草稿": "Claude 创建的插件",
    "审核 Claude 创建的插件": "经审核后启用",
    "没有可安装的新插件。": "暂无可安装的插件",
    "请回到受信任的桌面设置账户密码，再从此处登录。": "请先在本机面板中设置密码，再返回登录。",
    "默认使用 cage，也可填写云端程序的绝对路径。": "通常无需修改；程序安装在其他位置时，请填写完整路径。",
    "默认使用云端账户的 ~/.claude-cage/config.json": "留空则使用默认位置",
    "例如 C:\\ProgramData\\Cage Remote\\config.json": "留空则使用默认位置",
    "SSH": "远程主机",
    "Claude Desktop": "Claude 桌面版",
    "Tailscale": "异地组网",
    "Claude 账号管理": "Claude 账号",
    "外网已放行": "已联网",
    "外网已关闭": "无法联网",
    "外网状态待确认": "正在检查网络",
    "网络与隔离检查": "网络检查",
    "停止环境": "停止",
    "恢复浏览器": "重新连接",
    "浏览器连接尚未就绪，可以恢复连接或继续使用终端。": "画面未连接，请点“重新连接”。",
    "受信任的本机": "本机",
    "先注册用户名和密码，再选择客机系统并安装环境。": "设置用户名与密码，仅用于本机。",
    "注册后会生成恢复密钥。请保存到密码管理器，忘记密码时可用它恢复。": "完成后将生成恢复密钥，请妥善保存，用于忘记密码时恢复账户。",
    "账户资料仅保存在这台设备上": "账户仅保存在本机",
    "创建本地账户": "创建账户",
    "客机原生快捷键": "默认快捷键",
}

_JS = r"""
(() => { try {
  if (window !== window.top || location.protocol !== 'http:' || location.hostname !== 'localhost') return;
  const S = @@STATE@@, KEY = 'gl-skin';
  const W = @@WORDS@@, NAME = @@NAME@@;
  let cur = S;
  if (S.boot) { try { const v = JSON.parse(localStorage.getItem(KEY) || 'null'); if (v && v.css && v.rev === S.rev && v.at > S.born) cur = Object.assign({}, S, { css: v.css, mode: v.mode, blur: v.blur }); } catch (_) {} }
  else { try { localStorage.setItem(KEY, JSON.stringify({ css: S.css, mode: S.mode, blur: S.blur, rev: S.rev, at: Date.now() })); } catch (_) {} }

  const paint = () => {
    const root = document.documentElement; if (!root) return false;
    root.dataset.theme = cur.mode; root.dataset.preset = 'custom'; root.dataset.blurStatusNetwork = cur.blur;
    root.style.colorScheme = cur.mode; root.classList.toggle('gl-embed', cur.embed);
    if (root.classList.contains('gl-float') !== !!cur.floating) { root.classList.toggle('gl-float', !!cur.floating); setTimeout(() => window.dispatchEvent(new Event('resize')), 60); }
    if (window.__glBar) window.__glBar();
    let st = document.getElementById('gl-skin');
    if (!st) { st = document.createElement('style'); st.id = 'gl-skin'; }
    if (st.textContent !== cur.css) st.textContent = cur.css;
    const at = document.head || root; if (st.parentNode !== at || at.lastElementChild !== st) at.appendChild(st);
    return true;
  };
  const fav = () => document.querySelectorAll('link[rel*="icon"]').forEach(l => { if (l.getAttribute('href') !== '@@ICONURL@@') l.setAttribute('href', '@@ICONURL@@'); });
  window.__glPaint = paint;
  if (window.__glSkin) { window.__glSkin(cur); return; }
  window.__glSkin = v => { cur = v; paint(); };
  paint();

  const post = m => { try { if (window.chrome && chrome.webview) chrome.webview.postMessage(m); else window.webkit.messageHandlers.glCage.postMessage(JSON.stringify(m)); } catch (_) {} };
  const HZ = [60, 72, 75, 90, 100, 120, 144, 160, 165, 170, 175, 180, 200, 240, 250, 280, 300, 330, 360, 390, 480, 500, 540, 600];
  const measureHz = () => new Promise(done => {
    if (document.hidden) return done(0);
    const d = []; let p = 0;
    const f = t => { if (p && t > p) d.push(t - p); p = t; if (d.length < 80) requestAnimationFrame(f); else {
      const m = d.slice().sort((a, b) => a - b)[40], g = d.filter(x => Math.abs(x - m) < m * .3), r = 1000 * g.length / g.reduce((a, b) => a + b, 0);
      const near = HZ.reduce((a, b) => Math.abs(b - r) < Math.abs(a - r) ? b : a); done(r < 48 ? 0 : Math.max(60, Math.abs(near - r) / r < .035 ? near : Math.round(r))); } };
    requestAnimationFrame(f); setTimeout(() => done(0), 6000);
  });
  // 升高马上算数；降低要在前台连续三次一致，免得后台限速时把高刷屏认成 60
  const nextHz = async cur => {
    const v = await measureHz(); if (!v || v === cur) return cur; if (v > cur) return v;
    for (let i = 0; i < 2; i++) { await new Promise(r => setTimeout(r, 1500)); if (!document.hasFocus() || await measureHz() !== v) return cur; }
    return v;
  };

  // 画面帧率：量出屏幕刷新率，随窗口尺寸一起告诉虚拟机，并统计真正显示出来的帧数
  let hz = +(localStorage.getItem('gl-hz') || 0) || 0, bat = false, lastSize = null, shown = 0, due = false, moving = 0;
  // 显示端跟不上时自动降一档，稳住一阵再试着升回去；每台电脑按自己的实际表现来
  const Fit = hz => {
    const list = [];
    for (let n = 1; n <= 10; n++) {
      const v = Math.round(hz / n);
      if (v < 70) break;
      if (v <= 165) list.push(v);
    }
    list.push(60);
    let i = 0, bad = 0, good = 0, hold = 60, upAt = -1, t = 0;
    return {
      get lim() { return i ? list[i] : 0; },
      // 每秒一次，pace 表示画面在动时页面每秒实际能刷新几次
      feed(pace) {
        t++; const was = i;
        if (pace < list[i] * .9) { good = 0; if (++bad >= 3 && i < list.length - 1) { if (upAt >= 0 && t - upAt < 20) hold = Math.min(1800, hold * 2); i++; bad = 0; } }
        else { bad = 0; if (i && pace >= Math.min(list[i - 1] * 1.1, hz * .95)) { if (++good >= hold) { i--; good = 0; upAt = t; } } else good = 0; }
        return i !== was;
      } };
  };
  let fit = Fit(hz);
  const rawFetch = window.fetch.bind(window);
  // 画面越大每帧要画的点越多。默认按原尺寸画，保证文字清楚，超过上限时改用 60 帧（再高虚拟机画不过来，反而更卡）；
  // 选“流畅优先”才让虚拟机画小一点、由这边放大
  const AREA = 2.2e6;
  let sharp = localStorage.getItem('gl-sharp') !== '0', big = false;
  const shrink = b => {
    if (sharp || b.width * b.height <= AREA * 1.03) return b;
    const k = Math.max(Math.sqrt(AREA / (b.width * b.height)), .75 / b.scale);
    return k >= .97 ? b : { width: Math.max(320, Math.round(b.width * k / 2) * 2), height: Math.max(240, Math.round(b.height * k / 2) * 2), scale: Math.max(.75, Math.round(b.scale * k * 64) / 64) };
  };
  const fitted = {};
  const screenOf = u => { const m = /^\/api\/desktop-instances\/([^\/]+)\/resize$/.exec(u); return document.querySelector(m ? '#desktop-pane-' + CSS.escape(m[1]) + ' .account-desktop-screen canvas' : '#desktop-pane-default canvas'); };

  // 浏览器的标签栏和地址栏要等虚拟机里的标签通道就绪才会画，它比画面晚一秒左右；这里负责等它、丢了就补
  const solo = new Set(), line = {}, lost = {};
  const learn = d => { for (const i of [].concat(d && d.instances || (d && d.id ? d : []))) if (i && i.id) { if (i.browser_only) solo.add(i.id); else solo.delete(i.id); } };
  const WS = window.WebSocket;
  const Line = function (u, p) {
    const w = p === undefined ? new WS(u) : new WS(u, p);
    try { const m = /\/api\/desktop-instances\/([^\/?#]+)\/(vnc|browser-tabs)(?:[?#]|$)/.exec(String(u)); if (m) (line[m[1]] = line[m[1]] || {})[m[2]] = w; if (m && m[2] === 'browser-tabs') { w.glGot = 0; w.addEventListener('message', () => { w.glGot++; }); } } catch (_) {}
    return w;
  };
  Object.setPrototypeOf(Line, WS); Line.prototype = WS.prototype; window.WebSocket = Line;
  const nap = ms => new Promise(r => setTimeout(r, ms));
  const cred = async (u, o, r, id) => {
    for (let i = 0; i < 16 && r.ok && solo.has(id) && !(o && o.signal && o.signal.aborted); i++) {
      let d; try { d = await r.clone().json(); } catch (_) { break; }
      if (d.browser_tabs !== false) break;
      await nap(400); r = await rawFetch(u, o);
    }
    return r;
  };
  setInterval(() => {
    if (document.hidden) return;
    document.querySelectorAll('.account-desktop-pane[id^="desktop-pane-"]').forEach(pane => {
      const id = pane.id.slice(13), w = line[id] || {};
      if (!solo.has(id) || !pane.offsetHeight || pane.querySelector('.browser-headers') || !w.vnc || w.vnc.readyState !== 1) { if (pane.querySelector('.browser-headers')) delete lost[id]; else if (lost[id]) lost[id].t = 0; return; }
      const m = lost[id] || (lost[id] = { t: 0, n: 0 }), again = [...pane.children].find(e => e.tagName === 'BUTTON');
      if (again && m.own) { m.own = false; again.click(); return; }
      const tabs = w['browser-tabs'], on = tabs && tabs.readyState === 1;
      // 标签通道已经有回应，只是浏览器还没开好：多等一会儿，不去打断它
      if (++m.t < Math.max(on && tabs.glGot ? 12 : 0, Math.min(30, 3 * 2 ** m.n))) return;
      m.t = 0; m.n++;
      if (again) again.click(); else if (on) { m.own = true; tabs.close(); } else w.vnc.close();
      post({ id: '', request: { action: 'glNote', note: 'browser-bar', how: again ? 'click' : on ? 'tabs' + tabs.glGot : 'vnc', n: m.n } });
    });
  }, 1000);
  let opened = null;
  window.fetch = async (u, o) => {
    let want = 0, key = '';
    if (o && o.method === 'POST' && typeof u === 'string' && /^\/api\/desktop-instances\/[^\/]+\/browser$/.test(u.split('?')[0])) opened = { u, o: Object.assign({}, o, { signal: undefined }), t: Date.now() };
    try {
      if (o && o.method === 'POST' && typeof o.body === 'string' && typeof u === 'string' && /^\/api\/.+\/resize$/.test(u)) {
        const b = JSON.parse(o.body);
        if (b.width && b.height && b.scale) {
          lastSize = [u, o];
          const c = shrink(b), small = c !== b; big = c.width * c.height > AREA * 1.1;
          if (hz || small) {
            want = b.scale; const v = Object.assign({}, b, c);
            v.scale = Math.round(v.scale * 64) / 64 + (hz ? (bat || big ? 60 : fit.lim || hz) * 1e-7 : 0); o = Object.assign({}, o, { body: JSON.stringify(v) });
            // 页面发现实际尺寸和它要的不同会反复重设；已经是缩好的尺寸就直接答应
            if (small) { key = o.body; const e = screenOf(u); if (fitted[u] === key && e && e.width === v.width && e.height === v.height) return new Response(JSON.stringify({ ok: true, scale: want }), { status: 200, headers: { 'Content-Type': 'application/json' } }); }
          }
        }
      }
    } catch (_) {}
    let r = await rawFetch(u, o);
    try {
      const path = typeof u === 'string' ? u.split('?')[0] : '', one = /^\/api\/desktop-instances\/([^\/]+)\/vnc-credentials$/.exec(path);
      if (one) return await cred(u, o, r, one[1]);
      if (r.ok && (path === '/api/desktop-instances' || path === '/api/claude-account-browsers')) learn(await r.clone().json());
    } catch (_) {}
    if (!want || !r.ok) return r;
    try { const d = await r.clone().json(), sentScale = JSON.parse(o.body).scale; if (typeof d.scale === 'number' && Math.abs(d.scale - sentScale) < .01) { d.scale = want; if (key) fitted[u] = key; else delete fitted[u]; }
      return new Response(JSON.stringify(d), { status: r.status, headers: { 'Content-Type': 'application/json' } }); } catch (_) { return r; }
  };
  const flipSharp = () => { sharp = !sharp; try { localStorage.setItem('gl-sharp', sharp ? '1' : '0'); } catch (_) {} resend(); bar(); };
  const resend = () => { if (lastSize) window.fetch(lastSize[0], lastSize[1]).catch(() => {}); };
  let busyHz = false;
  const checkHz = async () => {
    if (busyHz) return; busyHz = true;
    const v = await nextHz(hz); busyHz = false;
    // 画面正忙时量出来会偏低，不算数
    if (v === hz || v < hz && performance.now() - moving < 8000) return;
    // 换屏后先清掉旧屏的限帧和升降档计数，静止画面也能立即按新刷新率重发。
    hz = v;
    fit = Fit(hz);
    try { localStorage.setItem('gl-hz', String(v)); } catch (_) {}
    resend();
  };
  setTimeout(checkHz, 1200); setInterval(checkHz, 30000);
  try { if (navigator.getBattery) navigator.getBattery().then(b => { const f = () => { const v = !b.charging; if (v !== bat) { bat = v; resend(); } }; f(); b.addEventListener('chargingchange', f); }).catch(() => {}); } catch (_) {}
  const draw = CanvasRenderingContext2D.prototype.drawImage;
  CanvasRenderingContext2D.prototype.drawImage = function (src) {
    if (!due && src instanceof HTMLCanvasElement && !src.isConnected && this.canvas.isConnected) { due = true; requestAnimationFrame(() => { due = false; shown++; }); }
    return draw.apply(this, arguments);
  };
  let tick = performance.now(), sent = '';
  setInterval(() => {
    const now = performance.now(), n = Math.round(shown * 1000 / Math.max(1, now - tick)); tick = now; shown = 0;
    if (n >= 30) moving = now;
    // 窗口不在前台时系统会给页面限速，那时量的不算
    if (n >= 30 && hz && !bat && !document.hidden && document.hasFocus()) {
      const sampleFit = fit;
      let k = 0, t0 = 0;
      const f = x => {
        if (sampleFit !== fit) return; // 采样中途换了屏，丢弃混合样本
        if (!t0) t0 = x; else k++;
        if (x - t0 < 600) return requestAnimationFrame(f);
        if (document.hasFocus() && fit.feed(k * 1000 / (x - t0))) resend();
      };
      requestAnimationFrame(f);
    }
    const lim = bat ? 0 : big && hz > 60 ? 60 : fit.lim, v = JSON.stringify([n, hz, bat, lim]); if (v === sent) return; sent = v;
    post({ id: '', request: { action: 'glFps', fps: n, hz, bat, lim } });
  }, 1000);

  // 名字和用词
  const skip = ['SCRIPT', 'STYLE', 'TEXTAREA', 'INPUT', 'CODE', 'PRE', 'CANVAS'];
  const word = v => { const k = v.trim(); if (Object.prototype.hasOwnProperty.call(W, k)) return v.replace(k, W[k]);
    if (v.includes('本机环境')) v = v.replace(/本机环境/g, '虚拟机');   // 面板里“本机环境”是另一个菜单
    if (v.includes('Claude Desktop') && /[\u4e00-\u9fff]/.test(v)) v = v.replace(/ ?Claude Desktop ?/g, ' Claude 桌面版').replace(/^ /, '');
    if (v.includes('Cage')) v = v.replace(/手机(?:上的)? ?Cage(?: ?(?:App|应用|客户端))? ?/g, '手机上的配套应用');
    return v.includes('Cage') ? v.replace(/(^|[^\w.\/\\-])Cage(?![\w.\/\\-])(?: ?(?:隔离环境|环境|工作台|应用))?(?: (?=[\u4e00-\u9fff]))?/g, (_, a) => a + NAME) : v; };
  const text = n => { const p = n.parentElement; if (!p || skip.includes(p.tagName) || p.isContentEditable || p.closest('.xterm,.monaco-editor,[contenteditable],[data-user-text]')) return;
    const v = n.nodeValue; if (!v) return; const w = word(v); if (w !== v) n.nodeValue = w; };
  const attrs = e => { for (const a of ['title', 'aria-label', 'placeholder']) { const v = e.getAttribute && e.getAttribute(a); if (v && (/Cage|本机环境/i.test(v) || Object.prototype.hasOwnProperty.call(W, v.trim()))) { const w = word(v); if (w !== v) e.setAttribute(a, w); } } };
  const walk = r => { if (r.nodeType === 3) return text(r); if (r.nodeType !== 1) return; attrs(r);
    const w = document.createTreeWalker(r, 5); while (w.nextNode()) { const n = w.currentNode; n.nodeType === 3 ? text(n) : attrs(n); } };

  // 面板直接调用里面的功能
  const q = s => document.querySelector(s);
  const btn = s => { const e = q(s); return e && (e.closest('button') || e); };
  const FIND = {
    home: () => q('.sidebar-brand'),
    browser: () => q('.browser-nav .sidebar-link'),
    desktop: () => [...document.querySelectorAll('.sidebar-navigation .sidebar-link')].find(b => b.querySelector('.lucide-monitor') && !b.closest('.browser-nav')),
    accounts: () => btn('.sidebar-navigation .lucide-users-2'),
    plugins: () => q('.host-plugins-entry'),
    ssh: () => q('.ssh-navigation'),
    tailscale: () => btn('.sidebar-navigation .lucide-network'),
    settings: () => btn('.sidebar-footer-actions .lucide-settings'),
  };
  // 有多个账号时，工作台把“浏览器”“Claude 桌面版”换成只能展开、收起的分组，真正的入口在分组的列表里
  const groupOf = e => e && e.hasAttribute('aria-expanded') ? e.closest('.account-desktop-nav') : null;
  const rowsOf = g => [...g.querySelectorAll('.account-desktop-list .account-desktop-row > .sidebar-link')];
  const nameOf = b => ((b.querySelector('.account-desktop-label') || b).textContent || '').trim();
  const usedRow = {};   // 每个分组上次打开的是哪一个
  // 该打开哪一个：正在显示的 → 上次用的 → 已在运行的 → 第一个
  const pickRow = (k, rows) => rows.find(b => b.parentElement.classList.contains('active')) || rows.find(b => usedRow[k] && nameOf(b) === usedRow[k]) || rows.find(b => b.querySelector('.account-desktop-status')) || rows[0];
  // 打开“网页浏览”“Claude 桌面版”：一直跟到画面真的出来为止。
  // 刚开机时入口还不能点就等着，没打开就再试，最后还不行就把原因摆出来，不能悄悄停在首页
  const OPEN = { browser: '网页浏览', desktop: 'Claude 桌面版' };
  let want = null, fail = null;
  const panes = () => [...document.querySelectorAll('.account-desktop-pane')].filter(e => e.offsetHeight).map(e => e.id).join();
  const cover = (title, note, k) => {
    let el = document.getElementById('gl-wait'); if (!title) { if (el) el.remove(); document.documentElement.classList.remove('gl-opening'); return; }
    if (!el) { el = document.createElement('div'); el.id = 'gl-wait'; document.body.appendChild(el); document.documentElement.classList.add('gl-opening'); }
    const sig = title + '|' + note; if (el.dataset.sig === sig) return; el.dataset.sig = sig; el.textContent = '';
    const add = (t, s, p) => { const x = document.createElement(t); if (s) x.textContent = s; (p || el).appendChild(x); return x; };
    if (!k) add('i'); add('b', title); if (note) add('span', note);
    if (k) { const d = add('div'); for (const [s, f] of [['重试', () => window.__glNav(k)], ['返回', () => stopOpen()]]) { const b = add('button', s, d); b.type = 'button'; b.onclick = f; } }
  };
  const stopOpen = () => { if (!want && !fail) return; want = fail = null; cover(''); later(); };
  const openView = async k => {
    const me = want = { k }, t0 = Date.now(), before = panes(); let tries = 0, at = 0, said = ''; fail = null; cover(''); later();
    const done = () => { const n = panes(); return n && (state().nav === k || tries > 0 && n !== before); };
    while (want === me) {
      if (done()) { want = null; cover(''); return later(); }
      if (vm && !vm.run && !vm.busy) return stopOpen();   // 虚拟机已经关了，由面板说明
      const m = tries && q('.status-feedback.transient'); if (m && !/声音/.test(m.textContent)) said = m.textContent.trim() || said;
      const e = FIND[k](), g = groupOf(e); let b = e;
      if (g) { if (e.getAttribute('aria-expanded') !== 'true') { e.click(); await wait(60); continue; } b = pickRow(k, rowsOf(g)); }
      const free = b && !b.disabled, past = Date.now() - t0;
      if (free && (!tries || Date.now() - at > 1500 * tries + 500)) {
        if (tries >= 3) break;
        tries++; if (g) usedRow[k] = nameOf(b); b.click(); at = Date.now();
      } else if (b && b.disabled && tries) at = Date.now();   // 正在启动，启动完再算有没有打开
      if (past > 180000) break;
      if (past > 500 && want === me) cover('正在打开 ' + OPEN[k] + '…', past > 6000 ? '虚拟机刚启动时需要多等一会儿，准备好后会自动打开' : '');
      await wait(100);
    }
    if (want !== me) return;
    const why = said || (vm && vm.err) || '虚拟机没有给出原因，请稍后重试';
    want = null; fail = { k, msg: why.slice(0, 240) }; cover(OPEN[k] + ' 没有打开', fail.msg, k); later();
  };
  // 自己在画面里点了别的，就不再抢着切换
  document.addEventListener('pointerdown', e => { if (want && e.isTrusted && !(e.target.closest && e.target.closest('#gl-wait,#gl-float'))) stopOpen(); }, true);
  const on = e => !!e && (!!(groupOf(e) && groupOf(e).querySelector('.account-desktop-row.active')) || e.classList.contains('selected') || e.getAttribute('aria-current') === 'page' || !!e.closest('.account-desktop-row.active,.selected'));
  const ready = () => !!q('.workbench-shell');
  const near = c => { const e = q('.status-bar ' + c); return e ? (e.closest('button') || e.parentElement).textContent.replace(/\s+/g, ' ').trim() : ''; };
  const info = () => ({
    net: near('button:first-of-type'), loc: near('.lucide-map-pin'), tz: near('.lucide-clock-3'), lat: near('.lucide-activity'),
    projects: [...document.querySelectorAll('[data-sidebar-project]')].slice(0, 30).map(e => ({ p: e.dataset.sidebarProject, n: (e.querySelector('.project-disclosure') || e).textContent.trim().slice(0, 60), t: e.querySelectorAll('.sidebar-tab').length })),
  });
  // 虚拟机本体开没开、正在做什么：每 2 秒问一次，忙的时候 1 秒
  let vm = null;
  const askVm = async () => {
    let gap = 2000;
    try {
      const c = await rawFetch('/api/client/context').then(x => x.json());
      const x = await rawFetch('/api/status?view=runtime', { headers: { 'X-Cage-Connection': c.connection_id || '' } });
      if (x.ok) { const d = await x.json(), j = d.job || {};
        const v = { run: !!d.vm_running, ready: !!d.ready, net: !!d.network_open, paused: !!d.network_paused, busy: !!j.running, kind: j.kind || '', msg: word(String(j.message || '')).slice(0, 120), err: j.running || j.canceled ? '' : word(String(j.error || '')).slice(0, 240) };
        if (v.busy) gap = 1000;
        // 第一次打开浏览器要读很多文件，慢的电脑会等到超时；第二次就快了，自动再开一次
        if (!v.busy && opened && v.err.includes('浏览器未能打开') && Date.now() - opened.t < 120000) { const a = opened; opened = null; gap = 1000; v.err = ''; rawFetch(a.u, a.o).catch(() => {}); post({ id: '', request: { action: 'glNote', note: 'browser-again' } }); }
        if (JSON.stringify(v) !== JSON.stringify(vm)) { vm = v; later(); } }
    } catch (_) {}
    setTimeout(askVm, gap);
  };
  setTimeout(askVm, 400);
  const state = () => {
    const s = { ready: ready(), nav: '', off: [], vm, want: want ? want.k : '', fail };
    // 首次安装、登录、出错重试等页面没有工作台，但已经有可以操作的内容，面板要把画面放出来
    if (!s.ready) { s.page = [...document.querySelectorAll('button,input')].some(e => !e.closest('.startup-language-slot,.startup-language')); return s; }
    for (const k in FIND) { const e = FIND[k](), g = groupOf(e), rows = g ? rowsOf(g) : []; if (!e || e.disabled || rows.length && rows.every(b => b.disabled)) s.off.push(k);
      const at = rows.find(b => b.parentElement.classList.contains('active')); if (at) usedRow[k] = nameOf(at); }
    s.info = info();
    if (q('.settings-page')) s.nav = 'settings';
    else if (q('.ssh-sidebar')) s.nav = 'ssh';
    else if (q('.plugin-sidebar:not([inert])')) s.nav = 'plugins';
    else { for (const k in FIND) if (k !== 'settings' && on(FIND[k]())) { s.nav = k; break; } }
    // 独立浏览器在工作台里挂在“Claude 桌面版”那一栏，这里按眼前真正显示的画面算
    if (s.nav === 'desktop' && [...document.querySelectorAll('.account-desktop-pane[id^="desktop-pane-"]')].some(e => e.offsetHeight && solo.has(e.id.slice(13)))) s.nav = 'browser';
    if (!s.nav && q('.sidebar-tab.active')) s.nav = 'terminal';
    if (s.nav === 'ssh') s.off = [];
    return s;
  };
  // 单独窗口顶上的标签
  const TABS = [['browser', '网页浏览'], ['desktop', 'Claude 桌面版'], ['terminal', '命令终端'], ['plugins', '插件扩展']];
  let barOf = null;
  const bar = window.__glBar = () => {
    let el = document.getElementById('gl-float');
    if (!cur.floating || !document.body) { if (el) el.remove(); return; }
    if (!el) {
      el = document.createElement('div'); el.id = 'gl-float';
      const add = (t, fn, k, tip) => { const b = document.createElement('button'); b.type = 'button'; b.textContent = t; if (k) b.dataset.k = k; if (tip) b.title = tip; b.onclick = fn; el.appendChild(b); return b; };
      for (const [k, t] of TABS) add(t, () => window.__glNav(k), k);
      el.appendChild(document.createElement('i'));
      add('清晰优先', flipSharp, 'sharp', '清晰优先：按原始分辨率显示，文字最清晰。流畅优先：大窗口下滚动更流畅，清晰度略有降低。点击切换');
      add('声音', () => window.__glNav('sound'), 'sound', '虚拟机的静音与音量');
      add('置顶', () => post({ id: '', request: { action: 'glFloatPin' } }), 'pin', '窗口始终置顶');
      add('全屏', () => post({ id: '', request: { action: 'togglePanelFullscreen' } }), '', '全屏显示（F11）');
      add('收回面板', () => post({ id: '', request: { action: 'glFloatDock' } }), '', '返回面板显示，任务不中断').className = 'gl-dock';
      document.body.appendChild(el);
    }
    const s = barOf || state(), off = s.vm && !s.vm.run ? ['browser', 'desktop', 'plugins'] : [];
    const at = ['browser', 'desktop', 'plugins'].includes(s.nav) ? s.nav : document.documentElement.dataset.glView === 'terminal' ? 'terminal' : '';
    el.querySelectorAll('[data-k]').forEach(b => { const k = b.dataset.k;
      b.classList.toggle('on', k === 'pin' ? !!cur.pin : k === at);
      if (k === 'pin') b.textContent = cur.pin ? '取消置顶' : '置顶'; else if (k === 'sharp') { b.classList.remove('on'); b.textContent = sharp ? '清晰优先' : '流畅优先'; } else b.disabled = !s.ready || (s.off || []).includes(k) || off.includes(k); });
  };
  let last = '', timer = 0;
  const tell = () => { timer = 0; const s = state(), t = JSON.stringify(s); barOf = s; bar(); if (t === last) return; last = t;
    const m = { id: '', request: { action: 'glState', state: s } };
    try { if (window.chrome && chrome.webview) chrome.webview.postMessage(m); else window.webkit.messageHandlers.glCage.postMessage(JSON.stringify(m)); } catch (_) {} };
  const later = () => { if (!timer) timer = setTimeout(tell, 120); };
  window.__glTell = () => { last = ''; tell(); };
  // 面板读写通知设置和归档对话（用这个页面自己的登录状态）
  window.__glApi = async (key, path, body) => {
    const r = { action: 'glApi', key, ok: false };
    try {
      const c = await fetch('/api/client/context').then(x => x.json());
      const h = { 'X-Cage-Connection': c.connection_id || '' }; if (body) h['Content-Type'] = 'application/json';
      const x = await fetch('/api' + path, { method: body ? 'POST' : 'GET', headers: h, body: body ? JSON.stringify(body) : undefined });
      const t = await x.text(); let d = null; try { d = JSON.parse(t); } catch (_) {}
      r.ok = x.ok; r.data = d; if (!x.ok) r.error = String((d && (d.message || d.error)) || t || x.status).slice(0, 200);
      if (x.ok && body && path === '/client/notifications') window.dispatchEvent(new CustomEvent('cage-notification-preferences', { detail: d }));
    } catch (e) { r.error = 'timeout'; }
    post({ id: '', request: r });
  };
  const wait = ms => new Promise(r => setTimeout(r, ms));
  const SEC = { account: 'user-2', vault: 'key-round', 'archived-sessions': 'archive', notifications: 'bell', mobile: 'smartphone', network: 'globe-2', region: 'clock-3', project: 'rotate-ccw' };
  const view = v => { document.documentElement.dataset.glView = v; later(); setTimeout(() => window.dispatchEvent(new Event('resize')), 30); };
  const leave = async (sel, ms) => { const b = btn(sel); if (b) { b.click(); await wait(ms); } };
  // 底部状态栏不显示，声音开关借它的位置单独弹出来；再点一次或点别处就收起
  // 这段脚本在页面刚创建时就运行，那时根节点还不存在，只能用到时再取
  const sounding = () => document.documentElement.classList.contains('gl-sound');
  const sound = on => { document.documentElement.classList.toggle('gl-sound', on); const b = q('.audio-controls > button'); if (b && (b.getAttribute('aria-expanded') === 'true') !== on) on ? b.click() : document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); };
  document.addEventListener('pointerdown', e => { if (sounding() && !(e.target.closest && e.target.closest('.audio-controls,[data-k=sound]'))) sound(false); }, true);
  // 切换时万一出错也要让人看见，不能点了没反应
  window.__glNav = key => go(key).catch(e => { want = null; const k = OPEN[key] ? key : ''; post({ id: '', request: { action: 'glNote', note: 'nav-error ' + String(e && e.message).slice(0, 28) } });
    if (k) { fail = { k, msg: '切换时出错，请重试' }; cover(OPEN[k] + ' 没有打开', fail.msg, k); later(); } });
  const go = async key => {
    if (key === 'sound') return sound(!sounding());
    if (sounding()) sound(false);
    stopOpen(); const turn = window.__glTurn = {};
    const i = key.indexOf(':'), kind = i < 0 ? key : key.slice(0, i), arg = i < 0 ? '' : key.slice(i + 1);
    if (kind !== 'sec') { await leave('.settings-page .back-to-workspace', 180); if (q('.settings-page')) return; }
    if (kind !== 'plugins') await leave('.plugin-sidebar:not([inert]) .lucide-arrow-left', 140);
    if (kind !== 'ssh') await leave('.ssh-sidebar .lucide-arrow-left', 260);
    if (!q('.sidebar-navigation')) await leave('.sidebar-expand', 200);
    if (window.__glTurn !== turn) return;   // 等待期间又点了别的标签
    view(kind === 'project' ? 'terminal' : kind);
    if (kind === 'sec') {
      if (!q('.settings-page')) { const b = FIND.settings(); if (b) b.click(); for (let n = 0; n < 20 && !q('.settings-page'); n++) await wait(60); }
      const b = btn('.settings-page .settings-nav-group .lucide-' + SEC[arg]); if (b) b.click();
    } else if (kind === 'project') {
      const p = [...document.querySelectorAll('[data-sidebar-project]')].find(e => e.dataset.sidebarProject === arg);
      const tab = p && p.querySelector('.sidebar-tab button'); const t = tab || (p && p.querySelector('.lucide-terminal-square') && p.querySelector('.lucide-terminal-square').closest('button'));
      if (t && !t.disabled) t.click();
    } else if (kind === 'terminal') {
      const tab = q('.sidebar-tab.active button') || q('.sidebar-tab button'); if (tab) tab.click(); else { const h = FIND.home(); if (h) h.click(); }
    } else if (OPEN[kind]) { await openView(kind);
    } else { const e = FIND[kind] && FIND[kind](); if (e && !e.disabled && !(kind === 'ssh' && q('.ssh-sidebar'))) e.click(); }
    later();
  };

  const start = () => {
    walk(document.documentElement);
    new MutationObserver(ms => { for (const m of ms) {
      if (m.type === 'characterData') text(m.target); else if (m.type === 'attributes') { if (m.attributeName !== 'class') attrs(m.target); } else m.addedNodes.forEach(walk); }
      later(); const st = document.getElementById('gl-skin'); if (!st) paint(); })
      .observe(document.documentElement, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ['title', 'aria-label', 'placeholder', 'class', 'disabled', 'inert', 'aria-current'] });
    later();
  };
  if (document.documentElement) start(); else { const o = new MutationObserver(() => { if (document.documentElement) { o.disconnect(); paint(); start(); } }); o.observe(document, { childList: true }); }
  document.addEventListener('DOMContentLoaded', () => { paint(); fav(); later(); });
} catch (_) {} })();
"""


def _extra_vars(css_vars: dict, mode: str) -> dict:
    """面板里有、工作台没有的几种颜色。"""
    dark = mode != "light"
    ring = str(css_vars.get("--accent-ring") or "rgba(47, 124, 246, 0.26)")
    w = "255,255,255" if dark else "15,23,42"
    return {
        "--gl-card": css_vars.get("--gl-card") or css_vars.get("--paper"),
        "--gl-soft": ring.rsplit(",", 1)[0] + (", 0.14)" if dark else ", 0.10)"),
        "--gl-sheen": "rgba(255,255,255,.024)" if dark else "rgba(255,255,255,0)",
        "--gl-text2": "#b0b0b8" if dark else "#52525b",
        "--gl-text3": "#85858e" if dark else "#7b7b85",
        "--gl-hover": f"rgba({w},.045)",
        "--gl-active": f"rgba({w},{'.085' if dark else '.07'})",
        "--gl-blockh": f"rgba({w},{'.10' if dark else '.08'})",
        "--gl-line2": f"rgba({w},{'.13' if dark else '.15'})",
        "--line": f"rgba({w},{'.07' if dark else '.09'})",
        "--border": f"rgba({w},{'.07' if dark else '.09'})",
    }


def build_skin_css(css_vars: dict, app_doc: dict) -> str:
    mode = str(app_doc.get("mode") or "dark")
    merged = {**css_vars, **_extra_vars(css_vars, mode)}
    rules = "".join(f"{k}:{v}!important;" for k, v in merged.items() if v)
    rules += f"--ui-font-size:{int(app_doc.get('uiFontSize') or 14)}px!important;--code-font-size:{int(app_doc.get('codeFontSize') or 13)}px!important;"
    return ":root,html[data-theme]{" + rules + "}" + _CSS.replace("@@ICONURL@@", _ICON)


_MENU = r"""
/* 右键菜单：剪切、复制、粘贴、全选 */
(() => {
  if (window.__glMenu) return; window.__glMenu = true;
  const READ = () => Promise.resolve(window.webkit.messageHandlers.cage.postMessage({ action: 'clipboardRead' }));
  let box = null;
  const field = t => {
    const e = t && t.closest && t.closest('input,textarea,[contenteditable=""],[contenteditable="true"]');
    return e && !(e.tagName === 'INPUT' && !/^(text|search|url|tel|password|email|number)$/.test(e.type)) ? e : null;
  };
  const picked = e => {
    if (e && 'value' in e) { if (e.type === 'password') return ''; try { return e.selectionStart === null ? '' : e.value.slice(e.selectionStart, e.selectionEnd); } catch (_) { return ''; } }
    return String(window.getSelection() || '');
  };
  const close = () => { if (box) { box.remove(); box = null; } };
  const put = (e, t) => {
    e.focus();
    if (e.tagName === 'INPUT') t = t.replace(/[\r\n]+/g, e.type === 'password' ? '' : ' ').trim();
    if (document.execCommand('insertText', false, t)) return;
    if ('value' in e) { const set = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e), 'value').set; set.call(e, e.value + t); e.dispatchEvent(new Event('input', { bubbles: true })); }
  };
  const term = (h, t) => { const e = h.querySelector('textarea'); if (!e) return; e.focus(); const d = new DataTransfer(); d.setData('text/plain', t); e.dispatchEvent(new ClipboardEvent('paste', { clipboardData: d, bubbles: true, cancelable: true })); };
  const open = (ev, items) => {
    close(); box = document.createElement('div'); box.id = 'glCtx'; box.setAttribute('role', 'menu');
    box.style.cssText = 'position:fixed;z-index:2147483647;min-width:136px;padding:5px;border-radius:10px;font-size:13px;line-height:1;background:var(--card,var(--surface,Canvas));color:var(--text,var(--ink,CanvasText));border:1px solid var(--border,rgba(128,128,128,.3));box-shadow:0 12px 32px rgba(0,0,0,.28);user-select:none';
    for (const [name, key, on, run] of items) {
      const b = document.createElement('div'); b.setAttribute('role', 'menuitem'); if (!on) b.setAttribute('aria-disabled', 'true');
      b.style.cssText = 'display:flex;justify-content:space-between;gap:24px;padding:9px 10px;border-radius:7px;cursor:' + (on ? 'pointer' : 'default') + ';opacity:' + (on ? 1 : .4);
      const k = document.createElement('span'); k.textContent = key; k.style.opacity = .55; b.append(name, k);
      if (on) { b.onmouseenter = () => { b.style.background = 'rgba(128,128,128,.16)'; }; b.onmouseleave = () => { b.style.background = ''; }; b.onclick = () => { close(); run(); }; }
      box.append(b);
    }
    document.body.append(box);
    box.style.left = Math.max(6, Math.min(ev.clientX, innerWidth - box.offsetWidth - 6)) + 'px';
    box.style.top = Math.max(6, Math.min(ev.clientY, innerHeight - box.offsetHeight - 6)) + 'px';
  };
  document.addEventListener('contextmenu', ev => {
    if (ev.defaultPrevented || (box && box.contains(ev.target))) { if (box) ev.preventDefault(); return; }
    const m = /Mac/i.test(navigator.platform || '') ? '⌘' : 'Ctrl+', e = field(ev.target), t = !e && ev.target.closest && ev.target.closest('.xterm');
    const run = c => document.execCommand(c), paste = f => READ().then(x => { if (x) f(x); }).catch(() => {});
    if (t) { ev.preventDefault(); open(ev, [['复制', m + 'C', true, () => { t.querySelector('textarea')?.focus(); run('copy'); }], ['粘贴', m + 'V', true, () => paste(x => term(t, x))]]); return; }
    const s = picked(e);
    if (!e) { if (s.trim()) { ev.preventDefault(); open(ev, [['复制', m + 'C', true, () => run('copy')]]); } return; }
    const w = !e.readOnly && !e.disabled;
    ev.preventDefault();
    if (document.activeElement !== e) e.focus();
    open(ev, [['剪切', m + 'X', w && !!s, () => run('cut')], ['复制', m + 'C', !!s, () => run('copy')], ['粘贴', m + 'V', w, () => paste(x => put(e, x))], ['全选', m + 'A', !!(e.value ?? e.textContent), () => { e.focus(); e.select ? e.select() : run('selectAll'); }]]);
  });
  addEventListener('mousedown', ev => { if (box && box.contains(ev.target)) ev.preventDefault(); else close(); }, true);
  addEventListener('keydown', ev => { if (box && ev.key === 'Escape') { close(); ev.stopPropagation(); } }, true);
  addEventListener('blur', close); addEventListener('wheel', close, { passive: true, capture: true }); addEventListener('resize', close);
})();
"""


def build_skin_script(css_vars: dict, app_doc: dict, *, boot: bool = False, floating: bool = False, pin: bool = False) -> str:
    """boot=True 用在页面刚打开时，避免先闪一下旧图标和旧名字。"""
    state = {
        "css": build_skin_css(css_vars, app_doc),
        "mode": str(app_doc.get("mode") or "dark"),
        "blur": str(bool(app_doc.get("blurStatusNetwork"))).lower(),
        "boot": bool(boot),
        "embed": True,
        "floating": bool(floating),
        "pin": bool(pin),
        "rev": 1,
        "born": int(time.time() * 1000),   # 早于这个时间存下的配色可能已经过时，不采用
    }
    dump = lambda v: json.dumps(v, ensure_ascii=False).replace("</", "<\\/")
    return (_JS.replace("@@WORDS@@", dump(_WORDS)).replace("@@NAME@@", dump(VM_NAME)).replace("@@ICONURL@@", _ICON).replace("@@STATE@@", dump(state)) + (_MENU if boot else ""))
