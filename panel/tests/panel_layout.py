"""离线运行 python tests/panel_layout.py，需要 Playwright 和本机 Chrome。"""

from base64 import b64encode
from pathlib import Path

from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[1]
URL = "https://panel.test/"


def panel_html():
    html = (ROOT / "ui.html").read_text(encoding="utf-8")
    for key, name in {
        "ICON_DATA_URI": "icon.png",
        "FONT_INTER": "InterVariable-Latin.woff2",
        "FONT_MONO_400": "JetBrainsMono-Latin.woff2",
        "FONT_MONO_500": "JetBrainsMono-Medium.woff2",
    }.items():
        mime = "image/png" if name.endswith(".png") else "font/woff2"
        data = b64encode((ROOT / name).read_bytes()).decode()
        html = html.replace(f"__{key}__", f"data:{mime};base64,{data}")
    return html


AUDIT = """scale => {
  curFontScale = scale;
  applyViewportZoom();
  const pages = [...document.querySelectorAll('section.page')];
  const rect = el => el.getBoundingClientRect();
  const visible = el => el.offsetHeight && el.offsetWidth &&
    !['absolute','fixed'].includes(getComputedStyle(el).position);
  const results = {};
  let view;
  const check = (ok, what) => { if (!ok) throw Error(view + ' ' + what); };

  // 实际滚到底后测最后一个可见区块。空表格和空列表内部不要求填满。
  function checkBottom(box) {
    const name = box.id || box.className;
    const max = box.scrollHeight - box.clientHeight;
    if (max > 3) {
      check(['auto','scroll'].includes(getComputedStyle(box).overflowY), name + ' 内容被裁切');
      box.scrollTop = max;
      check(Math.abs(max - box.scrollTop) < 2, name + ' 无法滚到底');
    }
    const children = [...box.children].filter(visible);
    const gap = rect(box).bottom - Math.max(...children.map(el => rect(el).bottom));
    check(gap >= -3 && gap <= 26, name + ' 底部间距 ' + gap.toFixed(1) + 'px');
  }

  // 仅切换可见面板，不调用依赖桌面后端的加载、刷新操作。
  for (const page of pages) {
    pages.forEach(el => el.classList.toggle('active', el === page));
    const panes = [...page.querySelectorAll('.ab-pane, .ccb-pane')];
    for (const pane of panes.length ? panes : [page]) {
      view = pane.id;
      panes.forEach(el => el.classList.toggle('active', el === pane));
      check(Math.abs(innerHeight - rect(page).bottom) <= 6, '主面板未铺满窗口');
      checkBottom(page);
      if (pane !== page) checkBottom(pane);
      const nested = '.ab-col, .ab-list, .ab-news, .tools-pref-scroll, #cageWelcomeStage, ' +
                     '#ccb-pane-identities .two-col, .ccb-sys-overview-card';
      [...pane.querySelectorAll(nested)].filter(visible).forEach(checkBottom);
      if (view === 'ab-pane-mods') {
        const cols = [...pane.querySelectorAll('.ab-col')].map(rect);
        check(cols.length === 2 && cols[0].right <= cols[1].left &&
              Math.abs(cols[0].bottom - cols[1].bottom) < 2, '功能介绍双列未对齐');
        const heights = [...pane.querySelectorAll('.ab-li')].map(el => el.offsetHeight);
        check(heights.length && Math.min(...heights) >= 52 &&
              Math.max(...heights) - Math.min(...heights) <= 2, '功能入口行高异常');
      }
      if (view === 'ab-pane-news') {
        const rows = [...pane.querySelectorAll('.ab-news-row')];
        check(rows.length && rows.every(el => el.offsetHeight >= 48 &&
              rect(el.firstElementChild).right <= rect(el.lastElementChild).left &&
              el.scrollHeight <= el.clientHeight + 1), '更新条目过密或重叠');
      }
      results[view] = Math.round(innerHeight - rect(pane).bottom);
    }
  }
  return results;
}"""


def run():
    html = panel_html()
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True, args=["--disable-background-networking"])
        page = browser.new_page(service_workers="block", offline=True)
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.route("**/*", lambda route: route.fulfill(body=html, content_type="text/html; charset=utf-8")
                   if route.request.url == URL else route.abort())
        page.goto(URL)
        for state, label in {
            "ext_detected": "已安装", "ext_unknown": "待确认", "ext_disabled": "已停用",
            "need_ext": "待安装", "aligned": "已同步", "off": "待启用",
            "need_restart": "待重启", "policy_conflict": "策略冲突",
        }.items():
            page.evaluate("ec => ccbRenderExternalChromeState(ec)", {
                "installed": True, "state": state, "badge": "Chrome " + label, "summary": "说明 " + label,
            })
            assert page.locator("#ccbQuickChromePill").text_content() == label
            assert page.locator("#ccbChromeStatePill").text_content() == "Chrome " + label
            assert page.locator("#ccbQuickChromeDesc").text_content() == "说明 " + label
        page.evaluate("ccbRenderExternalChromeState({ installed: false })")
        for name in ("ccbQuickChromePill", "ccbChromeStatePill"):
            assert page.locator("#" + name).evaluate("el => el.style.display") == "none"
        print("PASS Chrome 扩展状态与快捷卡片")
        page.add_style_tag(content="* { transition: none !important; animation: none !important }")
        page.evaluate("document.fonts.ready")
        for width, height in [(1403, 851), (1920, 1080), (1000, 650)]:
            page.set_viewport_size({"width": width, "height": height})
            for scale in (1, 1.24):
                views = page.evaluate(AUDIT, scale)
                assert {"ab-pane-mods", "ab-pane-news", "ccb-pane-identities",
                        "ccb-pane-system", "pg-tools"} <= views.keys(), views
                assert not errors, errors
                print(f"PASS {width}x{height} {scale:.0%}  {len(views)} views")
        browser.close()


if __name__ == "__main__":
    run()
