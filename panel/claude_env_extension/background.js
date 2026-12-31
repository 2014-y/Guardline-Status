if (typeof importScripts === 'function') {
  try { importScripts('regions.js', 'preset.js'); } catch (_) {}
}

const DYNAMIC_HEADER_RULE_ID = 1001;
const DYNAMIC_OS_RULE_ID = 1002;
const MAIN_CS_ID = 'gl-env-main';
let scriptSyncChain = Promise.resolve();
const ALL_RESOURCE_TYPES = [
  'main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font',
  'object', 'xmlhttprequest', 'ping', 'csp_report', 'media', 'websocket', 'other'
];

const PANEL_DEFAULT_PORTS = [47921, 47922, 47923];
let activePanelPort = 0;
let lastPanelSeq = -1;
let lastPanelEnabled = null;
let lastPingCheckAt = 0;
let lastStandaloneProbeAt = 0;
let cachedEnvState = null;
let prefsRevision = 0;

const PRESET = globalThis.CLAUDE_DEFAULT_PRESET || globalThis.__gl_claude_preset__ || {};
// 面板打开的独立浏览器：启动参数里已经带好语言，请求头规则只在这次打开期间有效，
// 不留到下次（否则换了国家，下次第一个网页还会带着上个国家的语言）
const SLOT_MANAGED = PRESET.slot === true;
// 面板里没开“自动跟随出口”时，独立浏览器只按打开那一刻的设置走，不听面板的开关
const FOLLOW_PANEL = !(SLOT_MANAGED && PRESET.panelManaged === false);
let oldHeaderRulesCleared = false;
let panelMiss = 0;
let panelSlow = 0;
let recheckTimer = 0;

// 浏览器刚启动、或面板正忙的时候，第一次连不上很正常：先保持现状再问一次，确认面板真的关了才恢复本机环境
function shouldHold(panel) {
  if (panel === undefined) panelSlow++; else panelMiss++;
  if (panelMiss >= 2 || panelSlow >= 4) return false;
  if (!recheckTimer) {
    recheckTimer = setTimeout(() => {
      recheckTimer = 0;
      lastPingCheckAt = 0;
      quickCheckPanelOnPing();
    }, 1200);
  }
  return true;
}

function presetState() {
  const p = PRESET;
  const num = (v) => (typeof v === 'number' && isFinite(v) ? v : null);
  return {
    enabled: p.enabled === true,
    panelOfflinePaused: false,
    mode: p.mode || 'auto',
    regionId: p.regionId || 'us-east',
    country: p.country || 'US',
    label: p.label || '',
    tz: p.tz || 'America/New_York',
    locale: p.locale || 'en-US',
    langs: Array.isArray(p.langs) && p.langs.length ? p.langs : ['en-US', 'en'],
    acceptLang: p.acceptLang || 'en-US,en;q=0.9',
    tcpOs: '',
    exitCountry: p.country || '',
    unsupportedExit: '',
    claudeUnsupported: '',
    panelLinked: false,
    panelSeq: lastPanelSeq,
    skewMs: 0,
    correctionMs: Number(p.correctionMs) || 0,
    geoMode: p.geoMode || 'auto',
    geoCustom: Boolean(p.geoCustom),
    geoLat: num(p.geoLat),
    geoLon: num(p.geoLon),
    geoAccuracy: num(p.geoAccuracy) || 21.8,
    geoCity: p.geoCity || '',
    checkedAt: Number(p.ts) || Date.now()
  };
}

// 插件里存的开关和面板刚写好的设置，谁新听谁的
function mergedPrefs(stored) {
  const saved = (stored && stored.userPrefs) || {};
  const stale = !FOLLOW_PANEL && Number(PRESET.ts) > Number(saved.ts || 0);
  return Object.assign({
    enabled: Boolean(PRESET.enabled === true),
    mode: PRESET.mode || 'auto',
    regionId: PRESET.regionId || 'us-east',
    panelManaged: PRESET.panelManaged !== false
  }, stale ? {} : saved);
}

function detectHostOsName() {
  const ua = (self.navigator && self.navigator.userAgent) || '';
  if (/Windows NT/i.test(ua)) return 'Windows';
  if (/Macintosh|Mac OS X/i.test(ua)) return 'Mac OS';
  if (/Linux/i.test(ua) && !/Android/i.test(ua)) return 'Linux';
  return '';
}

function buildAlignedUa(origUa, targetOs) {
  if (!origUa || !targetOs) return origUa;
  const token = targetOs === 'Linux'
    ? 'X11; Linux x86_64'
    : (targetOs === 'Windows' ? 'Windows NT 10.0; Win64; x64' : (targetOs === 'Mac OS' ? 'Macintosh; Intel Mac OS X 10_15_7' : ''));
  if (!token) return origUa;
  return origUa.replace(/\((?:Windows NT [^)]+|Macintosh; [^)]+|X11; [^)]+)\)/, `(${token})`);
}

function osNameToCode(tcpOs) {
  if (!tcpOs) return 0;
  const host = detectHostOsName();
  if (host && tcpOs === host) return 0;
  if (tcpOs === 'Linux') return 1;
  if (tcpOs === 'Windows') return 2;
  if (tcpOs === 'Mac OS') return 3;
  return 0;
}

async function applyDynamicHeaders(acceptLangValue, enabled) {
  const dnr = chrome?.declarativeNetRequest;
  if (!dnr?.updateDynamicRules) return;
  try {
    const removeIds = [DYNAMIC_HEADER_RULE_ID, DYNAMIC_OS_RULE_ID];
    const perSession = SLOT_MANAGED && typeof dnr.updateSessionRules === 'function';
    const update = (o) => (perSession ? dnr.updateSessionRules(o) : dnr.updateDynamicRules(o));
    if (perSession && !oldHeaderRulesCleared) {
      oldHeaderRulesCleared = true;
      await dnr.updateDynamicRules({ removeRuleIds: removeIds }).catch(() => {});
    }
    if (!enabled) {
      await update({ removeRuleIds: removeIds });
      return;
    }
    const excluded = Array.isArray(globalThis.MAINLAND_EXCLUDED_DOMAINS)
      ? globalThis.MAINLAND_EXCLUDED_DOMAINS
      : ['cn', 'localhost', '127.0.0.1'];

    const addRules = [{
      id: DYNAMIC_HEADER_RULE_ID,
      priority: 10,
      action: {
        type: 'modifyHeaders',
        requestHeaders: [{
          header: 'Accept-Language',
          operation: 'set',
          value: acceptLangValue || 'en-US,en;q=0.9'
        }]
      },
      condition: {
        urlFilter: '*',
        excludedInitiatorDomains: excluded,
        excludedRequestDomains: excluded,
        resourceTypes: ALL_RESOURCE_TYPES
      }
    }];

    await update({
      removeRuleIds: removeIds,
      addRules
    });
  } catch (_) {}
}

function buildBitFilesForState(state) {
  if (!state || !state.enabled) {
    const offFiles = [];
    for (let k = 0; k < 9; k++) offFiles.push(`bits/b${k}.js`);
    offFiles.push('bits/apply.js');
    return offFiles;
  }
  let regIdx = CLAUDE_REGIONS.findIndex(r => r.id === state.regionId);
  if (regIdx < 0) regIdx = CLAUDE_REGIONS.findIndex(r => r.tz === state.tz && r.country === state.country);
  if (regIdx < 0) regIdx = CLAUDE_REGIONS.findIndex(r => r.tz === state.tz);
  if (regIdx < 0 || regIdx >= 511) regIdx = 0;
  const corrMs = (typeof state.correctionMs === 'number' && isFinite(state.correctionMs)) ? state.correctionMs : 0;
  const neg = corrMs < 0 ? 1 : 0;
  const tenths = Math.min(16383, Math.round(Math.abs(corrMs) / 100));
  const packed = ((regIdx & 0x1ff) | ((neg & 1) << 9) | ((tenths & 0x3fff) << 10)) >>> 0;
  const files = [];
  for (let k = 0; k < 24; k++) {
    if ((packed >>> k) & 1) files.push(`bits/b${k}.js`);
  }
  files.push('bits/apply.js');
  return files;
}

function applyDynamicMainScript(state) {
  if (!chrome?.scripting?.registerContentScripts) return Promise.resolve();
  scriptSyncChain = scriptSyncChain.then(async () => {
    const existing = await chrome.scripting.getRegisteredContentScripts({ ids: [MAIN_CS_ID] }).catch(() => []);
    const jsFiles = buildBitFilesForState(state);
    const def = {
      id: MAIN_CS_ID,
      matches: ['<all_urls>'],
      excludeMatches: ['*://localhost/*', '*://127.0.0.1/*', '*://*.cn/*'],
      js: jsFiles,
      runAt: 'document_start',
      world: 'MAIN',
      allFrames: true,
      matchOriginAsFallback: true,
      persistAcrossSessions: true
    };
    if (existing && existing.length) {
      const sameJs = Array.isArray(existing[0].js) && existing[0].js.join('|') === jsFiles.join('|');
      if (!sameJs) {
        await chrome.scripting.updateContentScripts([def]).catch(async () => {
          await chrome.scripting.unregisterContentScripts({ ids: [MAIN_CS_ID] }).catch(() => {});
          await chrome.scripting.registerContentScripts([def]).catch(() => {});
        });
      }
    } else {
      await chrome.scripting.registerContentScripts([def]).catch(() => {});
    }
  }).catch(() => {});
  return scriptSyncChain;
}

function applyWebRtcPolicy(enabled) {
  if (!chrome?.privacy?.network?.webRTCIPHandlingPolicy) return;
  try {
    if (enabled) {
      chrome.privacy.network.webRTCIPHandlingPolicy.set({
        value: 'disable_non_proxied_udp',
        scope: 'regular'
      });
    } else {
      chrome.privacy.network.webRTCIPHandlingPolicy.clear({ scope: 'regular' });
    }
  } catch (_) {}
}

function candidatePanelPorts() {
  const preset = globalThis.CLAUDE_DEFAULT_PRESET || {};
  const customPort = Number(preset.panelPort) || 0;
  if (customPort > 0) return [customPort];
  const ports = [];
  if (activePanelPort > 0) ports.push(activePanelPort);
  for (const p of PANEL_DEFAULT_PORTS) {
    if (!ports.includes(p)) ports.push(p);
  }
  return ports;
}

async function askPanel(port) {
  const ctl = new AbortController();
  let late = false;
  const timer = setTimeout(() => { late = true; ctl.abort(); }, 3500);
  try {
    const res = await fetch(`http://127.0.0.1:${port}/gl-region-sync`, {
      cache: 'no-store',
      signal: ctl.signal
    });
    const data = res.ok ? await res.json() : null;
    if (data && data.ok) {
      activePanelPort = port;
      panelMiss = panelSlow = 0;
      return data;
    }
    return null;
  } catch (_) {
    return late ? undefined : null;
  } finally {
    clearTimeout(timer);
  }
}

// 返回面板的设置；null = 面板没开；undefined = 面板开着但一时没回应
async function fetchPanelSync() {
  if (!FOLLOW_PANEL) return null;
  const [first, ...rest] = candidatePanelPorts();
  const r0 = await askPanel(first);
  if (r0 && r0.ok) return r0;
  const others = await Promise.all(rest.map(askPanel));
  return others.find((r) => r && r.ok) || (r0 === undefined || others.includes(undefined) ? undefined : null);
}

async function postPanelToggle(enabled) {
  for (const port of candidatePanelPorts()) {
    try {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 1200);
      const res = await fetch(`http://127.0.0.1:${port}/gl-region-toggle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: Boolean(enabled) }),
        cache: 'no-store',
        signal: ctl.signal
      });
      clearTimeout(timer);
      if (!res.ok) continue;
      const data = await res.json();
      if (data && data.ok) {
        activePanelPort = port;
        return data;
      }
    } catch (_) {}
  }
  return null;
}

async function probeClockAndExitGeo(needFineTz) {
  let skewMs = null;
  let exitCountry = '';
  let exitTz = '';
  let exitLat = null;
  let exitLon = null;
  let exitCity = '';

  const cfEndpoints = [
    'https://www.cloudflare.com/cdn-cgi/trace',
    'https://1.1.1.1/cdn-cgi/trace'
  ];
  for (const url of cfEndpoints) {
    try {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 5000);
      const t0 = Date.now();
      const res = await fetch(url, { cache: 'no-store', signal: ctl.signal });
      const t1 = Date.now();
      clearTimeout(timer);
      const text = await res.text();
      const tsMatch = text.match(/^ts=([\d.]+)/m);
      const locMatch = text.match(/^loc=([A-Za-z]{2})/m);
      if (tsMatch) {
        const serverMs = parseFloat(tsMatch[1]) * 1000;
        if (!Number.isNaN(serverMs)) skewMs = Math.round((t0 + t1) / 2 - serverMs);
      }
      if (locMatch) exitCountry = locMatch[1].toUpperCase();
      if (skewMs !== null) break;
    } catch (_) {}
  }

  if (skewMs === null) {
    try {
      const t0 = Date.now();
      const res = await fetch('https://www.microsoft.com/', { method: 'HEAD', cache: 'no-store' });
      const t1 = Date.now();
      const dateHdr = res.headers.get('date');
      if (dateHdr) {
        const serverMs = Date.parse(dateHdr);
        if (!Number.isNaN(serverMs)) skewMs = Math.round((t0 + t1) / 2 - serverMs);
      }
    } catch (_) {}
  }

  if (needFineTz && (!exitCountry || ['US', 'CA', 'AU', 'MX', 'BR', 'ID', 'KZ', 'ES', 'PT', 'RU'].includes(exitCountry))) {
    try {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 3200);
      const r = await fetch('https://ipwho.is/?fields=success,country_code,timezone,latitude,longitude,city', { cache: 'no-store', signal: ctl.signal });
      clearTimeout(timer);
      const j = await r.json();
      if (j && j.success !== false) {
        if (j.country_code) exitCountry = String(j.country_code).toUpperCase();
        if (j.timezone && j.timezone.id) exitTz = String(j.timezone.id);
        if (typeof j.latitude === 'number' && isFinite(j.latitude)) exitLat = j.latitude;
        if (typeof j.longitude === 'number' && isFinite(j.longitude)) exitLon = j.longitude;
        if (j.city) exitCity = String(j.city);
      }
    } catch (_) {}
  }

  lastStandaloneProbeAt = Date.now();
  return { skewMs, exitCountry, exitTz, exitLat, exitLon, exitCity };
}

function updateBadgeFromState(state) {
  if (!chrome?.action) return;
  if (!state || !state.enabled) {
    const pausedByPanel = Boolean(state && state.panelOfflinePaused);
    chrome.action.setBadgeText({ text: pausedByPanel ? '待机' : '关' });
    chrome.action.setBadgeBackgroundColor({ color: '#64748b' });
    chrome.action.setTitle({
      title: pausedByPanel
        ? 'Guardline 面板未运行：已自动恢复本机默认浏览器环境（启动面板即刻恢复同步）'
        : '海外环境同步：当前已关闭（可在 Guardline 面板或点击此图标开启）'
    });
    return;
  }
  if (state.unsupportedExit === 'CN') {
    chrome.action.setBadgeText({ text: '直连' });
    chrome.action.setBadgeBackgroundColor({ color: '#dc2626' });
    chrome.action.setTitle({
      title: '检测到出口为大陆直连 (CN)，海外网页已暂按备用地区保护，请开启海外代理节点！'
    });
    return;
  }
  const badgeCode = state.country || 'US';
  chrome.action.setBadgeText({ text: badgeCode });
  chrome.action.setBadgeBackgroundColor({ color: state.claudeUnsupported ? '#d97706' : '#16a34a' });
  const modeTxt = state.mode !== 'manual'
    ? (state.panelLinked ? '联动面板跟随 IP' : '自动跟随出口 IP')
    : '手动锁定';
  const osTxt = state.tcpOs ? ` · 系统指纹 ${state.tcpOs}` : '';
  chrome.action.setTitle({
    title: `海外环境同步 [${badgeCode} · ${state.tz || 'America/New_York'} · ${modeTxt}${osTxt} · 大陆网站保持直连]`
  });
}

async function syncEnvironment(overridePrefs, preloadedPanel) {
  // 弹窗、定时器和标签页可能同时检测。用户改过开关后，旧请求不能再写回状态。
  const revision = overridePrefs ? ++prefsRevision : prefsRevision;
  const stored = await chrome.storage.local.get(['userPrefs', 'envState']);
  const latestState = () => cachedEnvState || stored.envState || presetState();
  if (revision !== prefsRevision) return latestState();
  const preset = PRESET;
  const prefs = Object.assign(mergedPrefs(stored), overridePrefs || {});
  if (overridePrefs) prefs.ts = Date.now();

  const prev = stored.envState || cachedEnvState || {};
  let panel = preloadedPanel;
  if (panel === undefined) {
    panel = await fetchPanelSync();
    if (revision !== prefsRevision) return latestState();
    if (!panel && !overridePrefs && prefs.panelManaged !== false && shouldHold(panel)) {
      return cachedEnvState || stored.envState || presetState();
    }
  }
  if (!FOLLOW_PANEL) panel = null;
  const panelLinked = Boolean(panel && panel.ok);
  let effEnabled = Boolean(prefs.enabled);
  let panelOfflinePaused = false;

  if (panelLinked && typeof panel.enabled === 'boolean') {
    effEnabled = Boolean(panel.enabled);
    lastPanelEnabled = effEnabled;
    lastPanelSeq = typeof panel.seq === 'number' ? panel.seq : lastPanelSeq;
    let prefDirty = Boolean(overridePrefs);
    if (prefs.enabled !== effEnabled || prefs.panelManaged !== true) {
      prefs.enabled = effEnabled;
      prefs.panelManaged = true;
      prefDirty = true;
    }
    if (prefDirty) {
      await chrome.storage.local.set({ userPrefs: prefs });
    }
  } else {
    if (overridePrefs) {
      await chrome.storage.local.set({ userPrefs: prefs });
    }
    // 面板在，处理就在；若此前由 Guardline 面板联动管理且当前面板已退出，自动恢复本机默认环境
    if (prefs.panelManaged !== false) {
      if (effEnabled) panelOfflinePaused = true;
      effEnabled = false;
    }
  }

  if (revision !== prefsRevision) return latestState();
  if (!effEnabled) {
    const baseReg = CLAUDE_REGION_BY_ID.get(prev.regionId || prefs.regionId || preset.regionId || 'us-east') || findClaudeRegion('US', 'America/New_York');
    const offState = {
      enabled: false,
      panelOfflinePaused,
      mode: prefs.mode,
      regionId: baseReg.id,
      country: baseReg.country,
      label: baseReg.label,
      tz: baseReg.tz,
      locale: baseReg.locale,
      langs: baseReg.langs,
      acceptLang: baseReg.acceptLang,
      tcpOs: '',
      exitCountry: (panel && panel.exitCountry) || prev.exitCountry || '',
      unsupportedExit: '',
      claudeUnsupported: '',
      panelLinked,
      panelSeq: lastPanelSeq,
      skewMs: 0,
      correctionMs: 0,
      checkedAt: Date.now()
    };
    cachedEnvState = offState;
    await Promise.all([
      applyDynamicMainScript(offState),
      applyDynamicHeaders(null, false)
    ]);
    applyWebRtcPolicy(false);
    await chrome.storage.local.set({ envState: offState });
    updateBadgeFromState(offState);
    return offState;
  }

  let skewMs = typeof prev.skewMs === 'number' ? prev.skewMs : 0;
  let exitCountry = '';
  let exitTz = '';
  let tcpOs = '';
  let geoMode = (panelLinked && panel.geoMode) ? String(panel.geoMode) : (preset.geoMode || prev.geoMode || 'auto');
  let geoCustom = Boolean(panelLinked ? panel.geoCustom : (preset.geoCustom || false));
  let geoLat = (panelLinked && typeof panel.geoLat === 'number') ? panel.geoLat : (typeof preset.geoLat === 'number' ? preset.geoLat : null);
  let geoLon = (panelLinked && typeof panel.geoLon === 'number') ? panel.geoLon : (typeof preset.geoLon === 'number' ? preset.geoLon : null);
  let geoAccuracy = (panelLinked && typeof panel.geoAccuracy === 'number') ? panel.geoAccuracy : (typeof preset.geoAccuracy === 'number' ? preset.geoAccuracy : 21.8);
  let geoCity = (panelLinked && panel.geoCity) ? String(panel.geoCity) : (preset.geoCity || '');

  if (panelLinked) {
    exitCountry = String(panel.exitCountry || panel.country || '').toUpperCase();
    exitTz = String(panel.tz || '');
    if (typeof panel.skewMs === 'number' && isFinite(panel.skewMs)) {
      skewMs = Math.round(panel.skewMs);
    }
    if (panel.tcpOs && exitCountry !== 'CN') {
      tcpOs = String(panel.tcpOs);
    }
  } else {
    const probe = await probeClockAndExitGeo(prefs.mode === 'auto');
    if (revision !== prefsRevision) return latestState();
    if (probe.skewMs !== null) skewMs = probe.skewMs;
    exitCountry = probe.exitCountry;
    exitTz = probe.exitTz;
    if (!geoCustom && typeof probe.exitLat === 'number' && typeof probe.exitLon === 'number') {
      geoLat = probe.exitLat;
      geoLon = probe.exitLon;
      geoCity = probe.exitCity || geoCity;
    }
  }

  // 当本机系统时钟偏差 >= 1500ms 时通过 0ms 锁定时钟补偿，防止网页报“错误的设备时间”且保证单页内单调不跳变
  const absMs = Math.abs(skewMs);
  const correctionMs = absMs >= 1500 ? -skewMs : 0;

  let unsupportedExit = '';
  let claudeUnsupported = '';
  let targetReg = null;

  if (prefs.mode === 'manual') {
    targetReg = CLAUDE_REGION_BY_ID.get(prefs.regionId) || findClaudeRegion(preset.country || 'US', preset.tz || 'America/New_York');
    if (SLOT_MANAGED && targetReg && prefs.regionId === preset.regionId && preset.tz) {
      targetReg = Object.assign({}, targetReg, {
        country: preset.country || targetReg.country,
        label: preset.label || targetReg.label,
        tz: preset.tz,
        locale: preset.locale || targetReg.locale,
        langs: preset.langs || targetReg.langs,
        acceptLang: preset.acceptLang || targetReg.acceptLang
      });
    }
    if (exitCountry === 'CN') unsupportedExit = 'CN';
    else if (exitCountry && CLAUDE_UNSUPPORTED_COUNTRIES.has(exitCountry)) claudeUnsupported = exitCountry;
  } else if (panelLinked && panel.mode === 'manual' && panel.regionId) {
    targetReg = CLAUDE_REGION_BY_ID.get(panel.regionId) || findClaudeRegion(panel.country || 'US', panel.tz || 'America/New_York');
    if (exitCountry === 'CN') unsupportedExit = 'CN';
  } else {
    if (exitCountry === 'CN') {
      unsupportedExit = 'CN';
      targetReg = null;
    } else if (exitCountry || exitTz) {
      targetReg = (panelLinked && panel.regionId && CLAUDE_REGION_BY_ID.get(panel.regionId))
        || findClaudeRegion(exitCountry, exitTz);
      if (exitTz && targetReg && targetReg.country === exitCountry && targetReg.tz !== exitTz) {
        targetReg = Object.assign({}, targetReg, { tz: exitTz });
      }
      if (targetReg && CLAUDE_UNSUPPORTED_COUNTRIES.has(targetReg.country)) {
        claudeUnsupported = targetReg.country;
      }
    } else {
      targetReg = null;
    }
  }

  // auto 模式下若未检测到真实海外出口（如大陆直连 CN 或离线待测），绝不伪造任何写死国家，直接保持本机原生环境透传！
  if (!targetReg) {
    let hostTz = 'UTC';
    try { hostTz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch (_) {}
    const hostLoc = (typeof navigator !== 'undefined' && navigator.language) ? navigator.language : 'zh-CN';
    const passthroughState = {
      enabled: false,
      panelOfflinePaused: false,
      mode: prefs.mode,
      regionId: 'native',
      country: exitCountry || '',
      label: exitCountry === 'CN' ? '大陆直连 · 保持本机环境' : '待检测海外出口 · 保持本机环境',
      tz: hostTz,
      locale: hostLoc,
      langs: [hostLoc],
      acceptLang: '',
      tcpOs: '',
      exitCountry: exitCountry || '',
      unsupportedExit,
      claudeUnsupported: '',
      panelLinked,
      panelSeq: lastPanelSeq,
      skewMs: 0,
      correctionMs: 0,
      geoMode,
      geoCustom,
      geoLat: geoCustom ? geoLat : null,
      geoLon: geoCustom ? geoLon : null,
      geoAccuracy,
      geoCity: geoCustom ? geoCity : (exitCountry === 'CN' ? '大陆直连 · 保持本机' : '待检测海外出口 IP…'),
      checkedAt: Date.now()
    };
    cachedEnvState = passthroughState;
    await Promise.all([
      applyDynamicMainScript(passthroughState),
      applyDynamicHeaders(null, false)
    ]);
    applyWebRtcPolicy(false);
    await chrome.storage.local.set({ envState: passthroughState });
    updateBadgeFromState(passthroughState);
    return passthroughState;
  }

  const effTcpOs = '';

  const nextState = {
    enabled: true,
    panelOfflinePaused: false,
    mode: prefs.mode,
    regionId: targetReg.id,
    country: targetReg.country,
    label: targetReg.label,
    tz: targetReg.tz,
    locale: targetReg.locale,
    langs: targetReg.langs,
    acceptLang: targetReg.acceptLang,
    tcpOs: effTcpOs,
    exitCountry: exitCountry || prev.exitCountry || '',
    unsupportedExit,
    claudeUnsupported,
    panelLinked,
    panelSeq: lastPanelSeq,
    skewMs,
    correctionMs,
    geoMode,
    geoCustom,
    geoLat,
    geoLon,
    geoAccuracy,
    geoCity,
    checkedAt: Date.now()
  };

  cachedEnvState = nextState;
  applyWebRtcPolicy(true);
  await Promise.all([
    applyDynamicMainScript(nextState),
    applyDynamicHeaders(nextState.acceptLang, true)
  ]);
  await chrome.storage.local.set({ envState: nextState });
  updateBadgeFromState(nextState);
  return nextState;
}

async function quickCheckPanelOnPing() {
  const now = Date.now();
  if (now - lastPingCheckAt < 1200 && cachedEnvState) {
    return { ok: true, changed: false, state: cachedEnvState };
  }
  lastPingCheckAt = now;
  const panel = await fetchPanelSync();
  if (panel && panel.ok) {
    const stored = await chrome.storage.local.get(['userPrefs', 'envState']);
    const cur = stored.envState || cachedEnvState;
    const mode = (stored.userPrefs && stored.userPrefs.mode) || 'auto';
    const pEn = Boolean(panel.enabled);
    if (
      cur &&
      cur.panelLinked &&
      Boolean(cur.enabled) === pEn &&
      typeof panel.seq === 'number' &&
      panel.seq === lastPanelSeq &&
      (!pEn || mode !== 'auto' || (cur.tz === panel.tz && cur.country === panel.country))
    ) {
      cachedEnvState = cur;
      return { ok: true, changed: false, state: cur };
    }
    const next = await syncEnvironment(undefined, panel);
    const changed = !cur || Boolean(cur.enabled) !== Boolean(next.enabled) || cur.tz !== next.tz || cur.locale !== next.locale || (cur.tcpOs || '') !== (next.tcpOs || '') || cur.correctionMs !== next.correctionMs || (cur.geoMode || 'auto') !== (next.geoMode || 'auto') || cur.geoLat !== next.geoLat || cur.geoLon !== next.geoLon;
    return { ok: true, changed, state: next };
  }

  // 面板未在线：若属于面板联动模式，确认后切回待机并撤销所有请求头与脚本覆盖
  const stored = await chrome.storage.local.get(['userPrefs', 'envState']);
  const cur = stored.envState || cachedEnvState;
  const prefs = mergedPrefs(stored);
  const panelManaged = prefs.panelManaged !== false;
  if (panelManaged) {
    if (shouldHold(panel)) return { ok: true, changed: false, state: cur || presetState() };
    if (!cur || cur.enabled || cur.panelLinked || !cur.panelOfflinePaused) {
      const next = await syncEnvironment(undefined, null);
      return { ok: true, changed: true, state: next };
    }
    return { ok: true, changed: false, state: cur };
  }

  const localEn = Boolean(prefs.enabled);
  if (!localEn) {
    if (!cur || cur.enabled) {
      const next = await syncEnvironment(undefined, null);
      return { ok: true, changed: true, state: next };
    }
    return { ok: true, changed: false, state: cur };
  }
  if (now - lastStandaloneProbeAt > 120000 || !cachedEnvState || (cur && cur.tcpOs)) {
    const prev = cachedEnvState;
    const next = await syncEnvironment(undefined, null);
    const changed = !prev || Boolean(prev.enabled) !== Boolean(next.enabled) || prev.tz !== next.tz || prev.locale !== next.locale || (prev.tcpOs || '') !== (next.tcpOs || '');
    return { ok: true, changed, state: next };
  }
  return { ok: true, changed: false, state: cachedEnvState };
}

async function initExtension() {
  const stored = await chrome.storage.local.get(['envState']);
  // 面板刚写好的设置比上次关浏览器前存的新，就用新的
  const presetNewer = Number(PRESET.ts) > Number((stored.envState && stored.envState.checkedAt) || 0);
  if (stored.envState && !presetNewer) {
    cachedEnvState = stored.envState;
    const en = Boolean(stored.envState.enabled);
    applyWebRtcPolicy(en);
    await Promise.all([
      applyDynamicMainScript(stored.envState),
      applyDynamicHeaders(stored.envState.acceptLang, en)
    ]);
    updateBadgeFromState(stored.envState);
  } else {
    const bootState = presetState();
    const en = bootState.enabled;
    if (presetNewer && PRESET.tzSpoofEnabled !== false) {
      cachedEnvState = bootState;
      await chrome.storage.local.set({ envState: bootState });
    }
    applyWebRtcPolicy(en);
    await Promise.all([
      applyDynamicMainScript(bootState),
      applyDynamicHeaders(bootState.acceptLang, en)
    ]);
    updateBadgeFromState(bootState);
  }
  syncEnvironment();
  if (chrome?.alarms) {
    chrome.alarms.create('claude_env_sync', { periodInMinutes: 0.5 });
  }
}

initExtension();
chrome.runtime.onInstalled.addListener(() => initExtension());
chrome.runtime.onStartup.addListener(() => initExtension());

if (chrome?.alarms) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === 'claude_env_sync') quickCheckPanelOnPing();
  });
}
if (chrome?.tabs?.onActivated) {
  chrome.tabs.onActivated.addListener(() => { quickCheckPanelOnPing(); });
}
if (chrome?.tabs?.onCreated) {
  chrome.tabs.onCreated.addListener(() => { quickCheckPanelOnPing(); });
}
let _lastNavPingAt = 0;
if (chrome?.tabs?.onUpdated) {
  chrome.tabs.onUpdated.addListener((_tabId, changeInfo) => {
    if (changeInfo && changeInfo.status === 'loading') {
      const now = Date.now();
      if (now - _lastNavPingAt > 1500) {
        _lastNavPingAt = now;
        quickCheckPanelOnPing();
      }
    }
  });
}
if (chrome?.windows?.onFocusChanged) {
  chrome.windows.onFocusChanged.addListener((wid) => {
    if (wid !== chrome.windows.WINDOW_ID_NONE) quickCheckPanelOnPing();
  });
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || typeof msg !== 'object') return false;
  if (msg.type === 'PING_PANEL') {
    quickCheckPanelOnPing().then((res) => sendResponse(res));
    return true;
  }
  if (msg.type === 'RECHECK_ENV') {
    syncEnvironment().then((state) => sendResponse({ ok: true, state }));
    return true;
  }
  if (msg.type === 'TOGGLE_ENABLED') {
    const nextEn = Boolean(msg.enabled);
    if (!FOLLOW_PANEL) {
      // 独立浏览器的开关只控制当前浏览器，不能改动面板的全局设置。
      syncEnvironment({ enabled: nextEn, panelManaged: false }, null)
        .then((state) => sendResponse({ ok: true, state }));
      return true;
    }
    postPanelToggle(nextEn).then((panelReply) => {
      const ov = panelReply ? { enabled: nextEn, panelManaged: true } : { enabled: nextEn, panelManaged: !nextEn };
      syncEnvironment(ov, panelReply || null).then((state) => sendResponse({ ok: true, state }));
    });
    return true;
  }
  if (msg.type === 'SET_PREFS') {
    const patch = {};
    if (typeof msg.enabled === 'boolean') patch.enabled = msg.enabled;
    if (msg.mode) patch.mode = msg.mode;
    if (msg.regionId) patch.regionId = msg.regionId;
    syncEnvironment(patch).then((state) => sendResponse({ ok: true, state }));
    return true;
  }
  return false;
});
