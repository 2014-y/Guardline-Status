"""运行 python tests/panel_connections.py。需要 Playwright 和 Chrome，不连接真实设备。"""
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


HTML = Path(__file__).resolve().parents[1] / "ui.html"
URL = "https://panel.test/"
SOURCE = "192.168.31.11"
TARGET = "203.0.113.42"


def connection(cid, **changes):
    row = dict(id=cid, src="办公电脑", src_ip=SOURCE, src_port="52101",
               host="site.test", dst_ip=TARGET, port="443", network="tcp",
               node="DIRECT", rule="Domain", payload="site.test",
               down=4096, up=512, ds=200, us=20, age=15)
    row.update(changes)
    row["chain"] = ["Auto", row["node"]]
    return row


def open_panel(page):
    html = HTML.read_text(encoding="utf-8")

    def route(request):
        if request.request.url == URL:
            request.fulfill(content_type="text/html; charset=utf-8", body=html)
        else:
            request.abort()

    page.route("**/*", route)
    page.goto(URL)
    page.evaluate("""() => {
      dismissBootSplash();
      curPage = 'conns';
      document.querySelectorAll('section.page').forEach(el =>
        el.classList.toggle('active', el.id === 'pg-conns'));
      S = {host: 'router', logged_in: true, status: 'online', router: {}, clash: {}};
      syncPageLoader();
    }""")


def refresh(page, rows):
    page.evaluate("""rows => {
      S = {...S, clash: {conns: rows, conn_count: rows.length, down: 2048, up: 256}};
      renderConns();
    }""", rows)


def verify_connections(page):
    groups = page.locator("#cnTbody tr[data-cn-group]")
    details = page.locator("#cnTbody tr[data-cid]")
    search = page.locator("#cnSearch")

    def ids():
        return sorted(details.evaluate_all("rs => rs.map(r => r.dataset.cid)"))

    # 同一个访问可包含多个端口、传输协议和分流规则。
    pair = [connection("a"), connection("b", port="8443", network="udp", rule="Match")]
    refresh(page, pair)
    expect(groups).to_have_count(1)
    groups.first.click()
    assert ids() == ["a", "b"]
    group_toggle = groups.first.locator("button")
    expect(group_toggle).to_be_focused()
    refresh(page, [connection("a", ds=900), pair[1]])
    expect(group_toggle).to_be_focused()
    expect(group_toggle).to_have_attribute("aria-expanded", "true")
    assert ids() == ["a", "b"]

    # 分别只改变设备 IP、线路或目标。设备同名也必须区分。
    rows = pair + [connection("c", src_ip="192.168.31.12"),
                   connection("d", node="Line-2"), connection("e", host=TARGET, payload="other.test")]
    refresh(page, rows)
    expect(groups).to_have_count(4)
    page.locator("#cnNodeSel").select_option("Line-2")
    expect(groups).to_have_count(1)
    page.locator("#cnReset").click()
    expect(groups).to_have_count(4)
    page.evaluate("() => { S.clash.conn_count = 300; renderConns(); }")
    expect(page.locator("#cnSummary")).to_contain_text("共 300 条，已获取 5 条")
    page.locator("#cnModeRaw").click()
    assert ids() == ["a", "b", "c", "d", "e"]
    expect(page.locator("#cnDevSel option")).to_have_count(3)
    expect(page.locator("#cnNodeSel option")).to_have_count(3)
    search.fill("SITE.test")
    assert ids() == ["a", "b", "c", "d"]
    search.fill("")

    # 暂停期间后台继续更新。搜索、隐私切换、切换视图都应读取冻结的数据。
    pause = page.locator("#btnPauseConn")
    pause.click()
    refresh(page, [connection("new", host="new.test")])
    search.fill(TARGET)
    assert "e" in ids()
    search.fill("")
    panel = page.locator("#pg-conns")
    assert TARGET in panel.inner_text()
    page.evaluate("() => { privacyMode = true; renderConns(true); }")
    for mode in ("Raw", "Simple"):
        if mode == "Simple":
            page.locator("#cnModeSimple").click()
            expect(groups).to_have_count(4)
        else:
            assert ids() == ["a", "b", "c", "d", "e"]
        titles = panel.locator("[title]").evaluate_all("els => els.map(el => el.title)")
        visible = "\n".join([panel.inner_text(), *titles])
        for ip in (SOURCE, "192.168.31.12", TARGET):
            assert ip not in visible, f"{mode} 隐私模式仍显示 {ip}"
    pause.click()
    expect(groups).to_have_count(1)
    page.locator("#cnModeRaw").click()
    assert ids() == ["new"]

    # 后台将空 ID 解释为全量断开，单条操作必须在调用 API 前拒绝无效值。
    requests = page.evaluate("""async () => {
      const calls = [];
      window.pywebview = {api: {flush_clash_connections: async id => {
        calls.push(id);
        return {ok: false};
      }}};
      for (const id of [null, '', '   ']) await closeSingleConn(id);
      return calls;
    }""")
    assert not requests, f"无效 ID 被发送给断开接口 {requests}"


def main():
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome", headless=True,
                                     args=["--disable-background-networking"])
        try:
            page = browser.new_page(viewport={"width": 1400, "height": 850})
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            open_panel(page)
            verify_connections(page)
            assert not errors, errors
            print("PASS 连接聚合、明细、搜索、暂停快照、隐私和单条断开保护")
        finally:
            browser.close()


if __name__ == "__main__":
    main()
