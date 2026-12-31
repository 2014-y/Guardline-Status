"""运行 python tests/extension_page_compat.py，需要 Playwright 和 Chrome。所有测试页均在内存中提供。"""
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright


EXT = Path(__file__).resolve().parents[1] / "claude_env_extension"
PAGE = "https://compatibility.test/"
ACTIVE = {"enabled": True, "tz": "America/New_York", "locale": "en-US",
          "langs": ["en-US", "en"], "geoMode": "off"}
OFF = {"enabled": False}

# 保留引用即可判断是否修改过 API，无需依赖函数打印出的文本。
SNAPSHOT = """() => {
  window.snapshot = () => ({
    Date, dateConstructor: Date.prototype.constructor, dateSetter: Date.prototype.setHours,
    dateString: Date.prototype.toLocaleTimeString, formatter: Intl.DateTimeFormat,
    formatterConstructor: Intl.DateTimeFormat.prototype.constructor,
    numberString: Number.prototype.toLocaleString,
    timeOrigin: Object.getOwnPropertyDescriptor(Performance.prototype, 'timeOrigin').get,
    lang: Object.getOwnPropertyDescriptor(Navigator.prototype, 'language').get,
    position: Geolocation.prototype.getCurrentPosition, query: Permissions.prototype.query,
    toString: Function.prototype.toString, Worker, createURL: URL.createObjectURL,
    revokeURL: URL.revokeObjectURL, policy: trustedTypes.createPolicy
  });
  window.before = snapshot();
  window.changed = () => Object.entries(snapshot())
      .filter(([k,v]) => v !== before[k]).map(([k]) => k);
}"""

WORKER = """async () => {
  const source = '"use strict"; postMessage({strict: (function(){return this})() === undefined, url: self.location.href});';
  const url = URL.createObjectURL(new Blob([source], {type:'text/javascript'}));
  const policy = trustedTypes.createPolicy('test-worker', {
    createScriptURL: input => {
      if (input !== url) throw new TypeError('unexpected script URL');
      return input;
    }
  });
  const worker = new Worker(policy.createScriptURL(url));
  try {
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(Error('worker timeout')), 3000);
      worker.onmessage = e => {
        clearTimeout(timer);
        resolve({strict: e.data.strict, url: e.data.url === url});
      };
      worker.onerror = e => {clearTimeout(timer); reject(Error(e.message));};
    });
  } finally {
    worker.terminate();
    URL.revokeObjectURL(url);
  }
}"""


def sync(page, cfg):
    page.evaluate("""cfg => {
      document.dispatchEvent(new CustomEvent('__claude_env_sync__', {detail: JSON.stringify(cfg)}));
    }""", cfg)


def run(script):
    with sync_playwright() as pw:
        chrome = pw.chromium.launch(channel="chrome", headless=True, args=["--disable-background-networking"])
        print("Chrome", chrome.version)
        page = chrome.new_page(timezone_id="UTC", locale="en-GB")
        errors = []
        page.on('pageerror', lambda error: errors.append(str(error)))

        def route(req):
            if req.request.url == PAGE:
                req.fulfill(content_type="text/html", body="<!doctype html><title>Offline</title>",
                            headers={"Content-Security-Policy": "require-trusted-types-for 'script'; trusted-types test-worker"})
            else:
                req.abort()

        page.route("**/*", route)
        for initial in (OFF, ACTIVE):
            page.goto(PAGE)
            page.evaluate(SNAPSHOT)
            page.evaluate("cfg => {window.__gl_claude_preset__ = cfg}", initial)
            page.evaluate(script)
            if initial == OFF:
                assert page.evaluate("changed()") == [], page.evaluate("changed()")
                sync(page, ACTIVE)
            assert page.evaluate("Date !== before.Date")
            assert page.evaluate("Intl.DateTimeFormat().resolvedOptions().timeZone") == ACTIVE["tz"]
            result = page.evaluate(WORKER)
            assert result == {"url": True, "strict": True}, result
            assert not set(page.evaluate("changed()")) & {"Worker", "createURL", "revokeURL", "policy", "toString"}
            assert page.evaluate("""() => {
              class Day extends Date { tag() {return 1} }
              class Format extends Intl.DateTimeFormat { tag() {return 2} }
              return new Day().tag() + new Format().tag()
            }""") == 3
            # 有界循环，旧版会一直停在 01:00。
            assert page.evaluate("""() => {
              const d = new Date(2026, 2, 8, 0);
              const hours = [];
              for (let i = 0; i < 5; i++) {
                hours.push(d.getHours());
                d.setHours(d.getHours() + 1);
              }
              return hours;
            }""") == [0, 1, 3, 4, 5]
            assert page.evaluate("""() => {
              const d = new Date({[Symbol.toPrimitive]() {return 1234}, valueOf() {return 'invalid'}});
              const opts = {timeZone: 'UTC'};
              return d.getTime() === 1234 &&
                d.toLocaleTimeString('en-GB', opts) === before.dateString.call(d, 'en-GB', opts);
            }""")
            for _ in range(3):
                sync(page, OFF)
                assert page.evaluate("changed()") == [], page.evaluate("changed()")
                sync(page, ACTIVE)
            # 页面后续安装的实现不应在插件关闭时被抹掉。
            page.evaluate("() => {Date.prototype.setHours = window.pageMethod = function() {return 12}}")
            sync(page, OFF)
            assert page.evaluate("Date.prototype.setHours === pageMethod")
            assert page.evaluate("changed()") == ["dateSetter"]
            print("PASS", "initially active" if initial["enabled"] else "initially off",
                  "Worker, Trusted Types, subclasses, DST, date formatting, toggle and restore")
        page.goto(PAGE)
        page.evaluate(SNAPSHOT)
        page.evaluate("() => {Object.freeze(Intl.DateTimeFormat.prototype)}")
        page.evaluate(script)
        sync(page, ACTIVE)
        assert page.evaluate("changed()") == []
        assert not errors, errors
        print("PASS rollback after frozen prototype")
        chrome.close()


if __name__ == "__main__":
    source = Path(sys.argv[1]) if len(sys.argv) > 1 else EXT / "inject.js"
    run(source.read_text(encoding="utf-8"))
