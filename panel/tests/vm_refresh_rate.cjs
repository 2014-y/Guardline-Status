// node tests/vm_refresh_rate.cjs，离线模拟工作台计时器、屏幕刷新和虚拟机尺寸请求。
const assert = require('assert').strict;
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const source = fs.readFileSync(path.join(__dirname, '../guardline_vm_skin.py'), 'utf8');
const start = source.indexOf('  const HZ = [');
const end = source.indexOf('  const skip = [', start);
assert(start >= 0 && end > start);

const rates = [], reports = [], timers = new Map();
let now = 10000, fps = 70;
const ctx = vm.createContext({
  window: {
    WebSocket: class {},
    async fetch(url, opts) {
      const {scale} = JSON.parse(opts.body);
      rates.push(Math.round((scale - 1) * 1e7));
      return {ok: true, clone: () => ({json: async () => ({scale})})};
    }
  },
  navigator: {},
  document: {hidden: false, hasFocus: () => true, querySelectorAll: () => []},
  localStorage: {getItem: key => key === 'gl-hz' ? '144' : null, setItem() {}},
  CanvasRenderingContext2D: class {},
  performance: {now: () => now},
  post: ({request}) => reports.push(request),
  setInterval(fn, ms) { timers.set(ms, fn); },
  setTimeout(fn, ms) { if (ms === 1500) queueMicrotask(fn); },
  requestAnimationFrame(fn) { queueMicrotask(() => fn(now += 1000 / fps)); }
});
vm.runInContext(source.slice(start, end), ctx);

// 控制每秒的显示帧数，保留实际的 600ms 采样、档位计算与请求编码。
async function sample(pace) {
  fps = pace;
  now += 1000;
  vm.runInContext('shown = 70', ctx);
  timers.get(1000)();
  await new Promise(resolve => setImmediate(resolve));
}

async function run() {
  await ctx.window.fetch('/api/desktop-instances/default/resize', {
    method: 'POST', body: JSON.stringify({width: 1280, height: 720, scale: 1})
  });
  for (let i = 0; i < 3; i++) await sample(70);
  assert.deepEqual(rates, [144, 72]);

  // 留一轮尚未完成的旧屏采样，换屏后再让它返回低帧率。
  const raf = ctx.requestAnimationFrame;
  let pending;
  ctx.requestAnimationFrame = fn => { pending = fn; };
  await sample(70);
  ctx.requestAnimationFrame = raf;
  fps = 165;
  await timers.get(30000)();
  assert.deepEqual(rates, [144, 72, 165], '换屏后首个尺寸请求必须立即使用新刷新率');
  fps = 70;
  pending(now);
  await new Promise(resolve => setImmediate(resolve));
  await sample(70);
  assert.equal(reports[reports.length - 1].hz, 165);
  assert.equal(reports[reports.length - 1].lim, 0);
  await sample(70);
  assert.deepEqual(rates, [144, 72, 165], '旧屏采样不能计入新屏的降档次数');
  await sample(70);
  assert.deepEqual(rates, [144, 72, 165, 83], '新屏幕按自己的刷新率降档');

  fps = 165;
  await timers.get(30000)();
  assert.equal(rates.length, 4, '刷新率不变时不应重发或清除限帧');
  fps = 60;
  await timers.get(30000)();
  assert.equal(rates[rates.length - 1], 83, '画面繁忙时不采信临时偏低的测量');
  now += 9000;
  await timers.get(30000)();
  assert.equal(rates[rates.length - 1], 60, '切到低刷屏也应清除上一屏的限帧');
  console.log('PASS VM refresh rates', rates);
}
run().catch(err => { console.error(err); process.exitCode = 1; });
