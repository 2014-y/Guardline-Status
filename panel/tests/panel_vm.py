"""python -B tests/panel_vm.py。离线 Chrome 和模拟的桌面接口，不启动虚拟机。"""

from playwright.sync_api import expect, sync_playwright

from panel_layout import URL, panel_html


INIT = """() => {
  dismissBootSplash();
  curPage = 'cage';
  document.querySelectorAll('section.page').forEach(e => e.classList.toggle('active', e.id === 'pg-cage'));
  S = {theme: 'light', logged_in: true, status: 'online', router: {}};
  syncPageLoader();
  const hardware = {host_cpus:32, host_ram_gib:32, avail_ram_gib:17,
    max_manual_cpus:16, max_manual_ram_gib:24, auto_cpus:16, auto_ram_gib:8};
  window.resource = (automatic, cpus, ram, disk) => ({
    ok:true, hardware, allocation:{automatic, disk_gib:disk}, effective_disk_gib:disk,
    effective_cpus:cpus, effective_memory_gib:ram
  });
  window.statusDoc = {
    ok:true, platform:'windows', running:false, guide_accepted:true, virt_checked:false,
    bridge_mode:'router', bridge_label:'设备线路', resources:resource(false, 4, 6, 128),
    fitness:{level:'pending', items:[{key:'virt', state:'pending', have:'首次启动时检测'}]}
  };
  window.saves = [];
  window.bounds = [];
  window.fail = '';
  window.reply = async (m,...args) => {
    if (m === 'cage_sync_bounds') bounds.push(args);
    if (fail === m) { fail = ''; return {ok:false}; }
    if (m === 'cage_status') return structuredClone(statusDoc);
    if (m === 'cage_resources_read') return statusDoc.resources;
    if (m === 'cage_resources_save') {
      saves.push(args);
      return statusDoc.resources = resource(...args);
    }
    return {ok:true};
  };
  ccbCall = reply;
  return cageRefreshStatus();
}"""


def test_start(page):
    btn = page.locator("#btnCageHeroStart")
    msg = page.locator("#cageStageMsg")
    expect(btn).to_be_enabled()
    expect(msg).to_contain_text("首次启动")
    expect(page.locator("#cageGuideVirtDetail")).to_contain_text("启动时")
    expect(page.locator("#btnCageGuideConfirmStart")).to_be_enabled()
    page.evaluate("() => {fail='cage_status'; return cageRecheck()}")
    expect(btn).to_be_disabled()
    expect(msg).to_contain_text("重新检测")
    page.evaluate("""async () => {
      statusDoc.fitness = {level:'block',items:[{key:'virt',state:'block',tip:'请重新检测'}]};
      await cageRecheck();
    }""")
    expect(btn).to_be_disabled()
    expect(page.locator("#btnVmVirtGo")).to_be_hidden()
    expect(page.locator("#cageGuideVirtDetail")).to_contain_text("重新检测")
    page.evaluate("""async () => {
      statusDoc.virt_checked = statusDoc.virt_passed = true;
      statusDoc.fitness = {level:'fair',items:[{key:'free',state:'fair',tip:'建议降低内存配额'}]};
      await cageRecheck();
    }""")
    expect(msg).to_contain_text("建议降低内存")
    expect(btn).to_be_enabled()
    page.evaluate("""async () => {
      let finish;
      ccbCall = () => new Promise(resolve => {finish = resolve});
      const late = cageRefreshStatus();
      ccbCall = reply;
      statusDoc.fitness = {level:'good',items:[]};
      await cageRefreshStatus();
      finish({ok:true, running:false, fitness:{level:'wait'}});
      await late;
    }""")
    expect(msg).to_contain_text("配置检查通过")


def test_resources(page):
    expect(page.locator("#cagePlanTitle")).to_have_text("手动配置")
    save = page.locator("#btnCageResSave")
    page.evaluate("() => {fail='cage_resources_read'; return cageOpenResourcesModal()}")
    expect(save).to_be_disabled()
    expect(page.locator("#cageResHostPill")).to_have_text("读取失败")
    page.evaluate("cageOpenResourcesModal()")
    page.locator("#cageResManualBox button").last.click()
    disk = page.locator("#cageInpDisk")
    expect(disk).to_have_value("128")
    for invalid in ("", "24", "128.5", "513"):
        disk.fill(invalid)
        expect(save).to_be_disabled()
    disk.fill("171")
    page.locator("#cageInpRam").fill("21")
    expect(page.locator("#cageResLimitHint")).to_contain_text("可用内存不足")
    for mode, values in [("auto",[16,8,128]), ("manual",[8,21,171]), ("auto",[16,8,128])]:
        page.locator(f'[data-crmode="{mode}"]').click()
        assert page.evaluate("cageInputs().map(e => e.valueAsNumber)") == values
    page.evaluate("fail='cage_resources_save'")
    save.click()
    expect(save).to_be_enabled()
    save.click()
    expect(page.locator("#dlgCageResources")).to_be_hidden()
    assert page.evaluate("saves") == [[True, 16, 8, 128]]
    expect(page.locator("#cagePlanTitle")).to_have_text("自动配置")
    expect(page.locator("#vsRes")).to_contain_text("16 线程")


def test_first_install(page):
    page.evaluate("""() => {
      statusDoc.running = true;
      Object.assign(CAGE, {running:true, view:'home', first_run:true,
        nav:{ready:true, vm:{run:false, busy:false}, off:['browser']}});
      renderCage();
    }""")
    btn = page.locator("#btnVmMain")
    expect(btn).to_have_text("继续安装")
    expect(btn).to_be_enabled()
    page.evaluate("() => {CAGE.nav.vm.busy=true; renderCage()}")
    expect(btn).to_have_text("查看进度")
    expect(page.locator("#cageHomeT")).to_have_text("正在安装独立环境")
    btn.click()
    page.wait_for_function("bounds.at(-1)[0] && !CAGE._boundsBusy")
    page.evaluate("""() => {
      CAGE.first_run=false;
      cageOnNavState({ready:true, vm:{run:true, ready:true, net:true}});
    }""")
    expect(btn).to_have_text("打开浏览器")
    expect(page.locator("#cageHomeMsg")).to_have_text("网络正常")
    page.wait_for_function("!bounds.at(-1)[0] && !CAGE._boundsBusy")


def test_viewport(page):
    page.evaluate("""() => {
      bounds.length = 0;
      fail = 'cage_sync_bounds';
      Object.assign(CAGE,{running:true, view:'browser', nav:{ready:true,page:'browser'}});
      renderCage();
    }""")
    page.wait_for_function("bounds.filter(a => a[0]).length >= 2 && !CAGE._boundsBusy")
    page.evaluate("""() => {
      window.complete = null;
      ccbCall = async (m, ...args) => {
        const result = await reply(m,...args);
        if (m === 'cage_sync_bounds' && !complete) {
          await new Promise(resolve => {complete = resolve});
        }
        return result;
      };
      showModal('dlgCageMore',true);
      cageSyncViewportBounds();
    }""")
    page.wait_for_function("!!complete")
    assert not page.evaluate("bounds.at(-1)[0]")
    page.evaluate("""() => {
      showModal('dlgCageMore',false);
      cageSyncViewportBounds();
      complete();
    }""")
    page.wait_for_function("bounds.at(-1)[0] && !CAGE._boundsBusy")
    page.evaluate("() => {ccbCall=reply; toggleCageFullscreen(true)}")
    for width, height in [(1300, 822), (1290, 816), (1000, 650), (1403, 851)]:
        page.evaluate("bounds.length=0")
        page.set_viewport_size(dict(width=width, height=height))
        page.evaluate("() => {curFontScale = innerWidth < 1100 ? 1.24 : 1; applyViewportZoom()}")
        page.wait_for_function("bounds.length && !CAGE._boundsBusy")
        page.evaluate("""() => {
          const bar = document.querySelector('.winbar');
          if (bar.scrollWidth > bar.clientWidth + 1) throw Error('全屏工具栏越界');
          const [shown,x,y,w,h] = bounds.at(-1);
          if (!shown || w < .9 || h < .8 || x+w > 1.001 || y+h > 1.001) throw Error('画面定位错误');
        }""")
    page.evaluate("toggleCageFullscreen(false)")
    for view in ("home", "settings", "accounts"):
        page.evaluate("view => {CAGE.view = view; renderCage()}", view)
        page.wait_for_function("!bounds.at(-1)[0]")
        assert page.evaluate("""() => {
          const stage = $(cageNative());
          return stage.clientHeight > 0 && stage.scrollWidth <= stage.clientWidth + 1;
        }""")


def run():
    html = panel_html()
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True, args=["--disable-background-networking"])
        page = browser.new_page(service_workers="block", offline=True)
        page.set_default_timeout(5000)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.route("**/*", lambda r: r.fulfill(body=html, content_type="text/html; charset=utf-8")
                   if r.request.url == URL else r.abort())
        page.goto(URL)
        page.add_style_tag(content="* { transition: none !important; animation: none !important }")
        page.evaluate("document.fonts.ready")
        page.evaluate(INIT)
        for test in (test_start, test_resources, test_first_install, test_viewport):
            test(page)
            assert not errors, errors
            print("PASS", test.__name__)
        browser.close()


if __name__ == "__main__":
    run()
