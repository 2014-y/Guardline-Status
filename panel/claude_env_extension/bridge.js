// Isolated-world bridge: forwards active region + live clock correction to inject.js (MAIN world),
// skips Mainland China / local sites, and triggers ultra-fast Guardline panel sync on tab visit/focus.
(() => {
  const MAINLAND_ROOT_SET = new Set([
    'baidu.com', 'bdstatic.com', 'bdimg.com', 'baidubce.com', 'bcebos.com',
    'qq.com', 'gtimg.com', 'myqcloud.com', 'tencent.com', 'tencent-cloud.com', 'qcloud.com', 'servicewechat.com', 'weiyun.com', 'weixinbridge.com',
    'taobao.com', 'tmall.com', 'alicdn.com', 'alibaba.com', '1688.com', 'alipay.com', 'alipayobjects.com', 'aliyun.com', 'aliyuncs.com', 'dingtalk.com', 'fliggy.com', 'amap.com', 'ele.me', 'yuque.com',
    'jd.com', '360buyimg.com', 'jdpay.com', 'jcloudcs.com',
    'pinduoduo.com', 'yangkeduo.com', 'pddugc.com',
    'meituan.com', 'dianping.com', 'dpfile.com', 'sankuai.com',
    'bilibili.com', 'hdslb.com', 'bilivideo.com', 'b23.tv', 'biliapi.net',
    'douyin.com', 'iesdouyin.com', 'toutiao.com', 'bytedance.com', 'byteimg.com', 'snssdk.com', 'volcengine.com', 'volces.com', 'feishu.net',
    'xiaohongshu.com', 'xhscdn.com',
    'zhihu.com', 'zhimg.com', 'douban.com', 'doubanio.com',
    'weibo.com', 'weibocdn.com', 'sina.com', 'sinaimg.cn', 'sohu.com', 'sogou.com', 'so.com', '360.com', 'ifeng.com',
    '163.com', '126.com', '126.net', '127.net', 'yeah.net', 'netease.com', 'ydstatic.com', 'youdao.com',
    'kuaishou.com', 'yximgs.com', 'iqiyi.com', 'qiyipic.com', 'youku.com', 'tudou.com', 'mgtv.com', 'huya.com', 'douyu.com', 'yy.com', 'kugou.com',
    'ctrip.com', 'c-ctrip.com', 'qunar.com', 'didiglobal.com', 'xiaojukeji.com', 'vip.com', 'suning.com', 'sf-express.com', 'kuaidi100.com',
    'csdn.net', 'cnblogs.com', 'oschina.net', 'gitee.com', 'segmentfault.com', '51cto.com', 'nowcoder.com',
    'wps.com', 'shimo.im', 'processon.com', 'lanhuapp.com', 'mastergo.com',
    'huawei.com', 'huaweicloud.com', 'vmall.com', 'xiaomi.com', 'mi.com', 'miui.com', 'oppo.com', 'vivo.com', 'honor.com', 'lenovo.com',
    'qiniu.com', 'qiniudn.com', 'upyun.com', 'todesk.com', 'oray.com',
    'deepseek.com', 'kimi.com', 'doubao.com', 'baichuan-ai.com', 'tongyi.com', 'qianwen.com',
    'icbc.com', 'ccb.com', 'abchina.com', 'bankcomm.com', 'cmbchina.com', 'pingan.com', 'citicbank.com', 'spdb.com', 'cib.com', 'cebbank.com', 'psbc.com', 'unionpay.com', 'eastmoney.com', 'xueqiu.com'
  ]);

  const isBypassed = () => {
    try {
      const proto = String(location.protocol || '').toLowerCase();
      if (proto === 'file:' || proto === 'chrome:' || proto === 'chrome-extension:' || proto === 'moz-extension:' || proto === 'edge:' || proto === 'devtools:') return true;
      let h = String(location.hostname || '').trim().toLowerCase().replace(/\.$/, '');
      if (h === '127.0.0.1' && /^\/[0-9a-f]{48}\/(?:start|browser\.html)?$/.test(String(location.pathname || ''))) return false;
      if (!h && typeof self.origin === 'string' && self.origin && self.origin !== 'null') {
        try { h = new URL(self.origin).hostname.toLowerCase(); } catch (_) {}
      }
      if (!h && document.referrer) {
        try { h = new URL(document.referrer).hostname.toLowerCase(); } catch (_) {}
      }
      if (!h) return false;
      if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.lan') || h === '[::1]' || h === '::1') return true;
      if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) {
        const p = h.split('.').map(Number);
        if (p[0] === 127 || p[0] === 10 || (p[0] === 192 && p[1] === 168) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127)) return true;
        return false;
      }
      if (h === 'cn' || h.endsWith('.cn') || h.endsWith('.xn--fiqs8s') || h.endsWith('.xn--55qx5d') || h.endsWith('.xn--io0a7i')) return true;
      let cur = h;
      while (true) {
        if (MAINLAND_ROOT_SET.has(cur)) return true;
        const idx = cur.indexOf('.');
        if (idx < 0) break;
        cur = cur.slice(idx + 1);
      }
    } catch (_) {}
    return false;
  };

  if (isBypassed()) return;

  // 上次关浏览器前存的设置如果比面板刚写好的旧，就不拿来用（换过国家时会闪回上一个国家）
  const PRE = globalThis.__gl_claude_preset__ || {};
  const isStale = (st) => Number(PRE.ts) > Number((st && st.checkedAt) || 0);

  const send = (state) => {
    if (!state || typeof state !== 'object') return;
    try {
      document.dispatchEvent(new CustomEvent('__claude_env_sync__', {
        detail: JSON.stringify({
          enabled: Boolean(state.enabled),
          tz: state.tz,
          locale: state.locale,
          langs: state.langs,
          tcpOs: state.tcpOs || '',
          correctionMs: typeof state.correctionMs === 'number' ? state.correctionMs : 0,
          geoMode: state.geoMode || 'auto',
          geoCustom: Boolean(state.geoCustom),
          geoLat: typeof state.geoLat === 'number' ? state.geoLat : null,
          geoLon: typeof state.geoLon === 'number' ? state.geoLon : null,
          geoAccuracy: typeof state.geoAccuracy === 'number' ? state.geoAccuracy : 21.8
        })
      }));
    } catch (_) {}
  };

  let lastPingAt = 0;
  const pingPanel = () => {
    const now = Date.now();
    if (now - lastPingAt < 2500) return;
    lastPingAt = now;
    try {
      chrome.runtime.sendMessage({ type: 'PING_PANEL' }, (reply) => {
        void chrome.runtime.lastError;
        if (reply && reply.changed && reply.state) send(reply.state);
      });
    } catch (_) {}
  };

  try {
    chrome.storage.local.get(['envState'], (res) => {
      if (res && res.envState && !isStale(res.envState)) send(res.envState);
    });
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === 'local' && changes.envState && changes.envState.newValue) {
        send(changes.envState.newValue);
      }
    });
    if (window === window.top) {
      pingPanel();
      document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible') pingPanel();
      }, { passive: true });
      window.addEventListener('focus', pingPanel, { passive: true });
      setInterval(() => { if (document.visibilityState === 'visible') pingPanel(); }, 10000);
    }
  } catch (_) {}
})();
