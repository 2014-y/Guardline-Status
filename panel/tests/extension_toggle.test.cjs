// 离线运行：node tests/extension_toggle.test.cjs
const assert = require('assert').strict;
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const worker = fs.readFileSync(path.join(__dirname, '../claude_env_extension/background.js'), 'utf8');
const region = { id: 'jp', country: 'JP', tz: 'Asia/Tokyo' };

async function checkToggle(preset, linked) {
  const storage = {};
  const posts = [];
  let onMessage;
  const context = vm.createContext({
    CLAUDE_DEFAULT_PRESET: { enabled: true, mode: 'manual', regionId: region.id, ...preset },
    CLAUDE_REGION_BY_ID: new Map([[region.id, region]]),
    CLAUDE_UNSUPPORTED_COUNTRIES: new Set(),
    chrome: {
      runtime: {
        onInstalled: { addListener() {} },
        onStartup: { addListener() {} },
        onMessage: { addListener(fn) { onMessage = fn; } }
      },
      storage: { local: {
        get: async () => ({ ...storage }),
        set: async patch => Object.assign(storage, patch)
      } }
    },
    AbortController: class { abort() {} },
    setTimeout, clearTimeout,
    fetch: async (url, options) => {
      if (options.method === 'POST') posts.push(JSON.parse(options.body).enabled);
      const enabled = posts.length ? posts[posts.length - 1] : true;
      return { ok: true, json: async () => ({ ok: true, enabled, ...region }) };
    }
  });
  vm.runInContext(worker, context, { filename: 'background.js' });
  // 仅模拟外部检测。让后台启动时的异步同步完成后，再操作开关。
  context.probeClockAndExitGeo = async () => ({ exitCountry: region.country, skewMs: 0 });
  await new Promise(setImmediate);

  const send = msg => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(msg.type + ' 未返回')), 1000);
    onMessage(msg, {}, response => {
      clearTimeout(timer);
      resolve(response);
    });
  });
  for (const enabled of [false, true]) {
    const reply = await send({ type: 'TOGGLE_ENABLED', enabled });
    assert.equal(reply.ok, true);
    assert.equal(reply.state.enabled, enabled);
    assert.equal(reply.state.panelOfflinePaused, false);
    assert.equal(reply.state.panelLinked, linked);
    assert.equal(storage.userPrefs.enabled, enabled);
    assert.equal(storage.userPrefs.panelManaged, linked);
  }
  assert.deepEqual(posts, linked ? [false, true] : []);

  if (!linked) {
    // 打开弹窗会发起异步检测。模拟用户在检测完成前关闭插件。
    let finishProbe;
    context.probeClockAndExitGeo = () => new Promise(resolve => { finishProbe = resolve; });
    const pending = send({ type: 'RECHECK_ENV' });
    await new Promise(setImmediate);
    await send({ type: 'TOGGLE_ENABLED', enabled: false });
    finishProbe({ exitCountry: region.country, skewMs: 0 });
    const late = await pending;
    assert.equal(storage.envState.enabled, false, '旧的检测结果不能重新开启插件');
    assert.equal(late.state.enabled, false);
  }
}

(async () => {
  await checkToggle({ slot: true, panelManaged: false }, false);
  await checkToggle({ slot: true, panelManaged: true }, true);
  await checkToggle({}, true);
  console.log('PASS 独立浏览器、联动浏览器和普通安装的插件开关');
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
