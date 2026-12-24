let currentState = null;

function populateSelect(keyword, selectedId) {
  const sel = document.getElementById('regSelect');
  if (!sel || typeof CLAUDE_REGIONS === 'undefined') return;
  const kw = (keyword || '').trim().toLowerCase();
  const list = kw
    ? CLAUDE_REGIONS.filter(r =>
        r.label.toLowerCase().includes(kw) ||
        r.country.toLowerCase().includes(kw) ||
        r.tz.toLowerCase().includes(kw) ||
        r.id.toLowerCase().includes(kw))
    : CLAUDE_REGIONS;

  sel.innerHTML = '';
  if (!kw) {
    const hotGrp = document.createElement('optgroup');
    hotGrp.label = '常用地区';
    CLAUDE_REGIONS.filter(r => r.hot).forEach(r => {
      const opt = document.createElement('option');
      opt.value = r.id;
      opt.textContent = `[${r.country}] ${r.label} (${r.tz})`;
      hotGrp.appendChild(opt);
    });
    sel.appendChild(hotGrp);
  }

  const groups = new Map();
  list.forEach(r => {
    if (!groups.has(r.group)) groups.set(r.group, []);
    groups.get(r.group).push(r);
  });
  for (const [gname, items] of groups.entries()) {
    const og = document.createElement('optgroup');
    og.label = gname;
    items.forEach(r => {
      const opt = document.createElement('option');
      opt.value = r.id;
      opt.textContent = `[${r.country}] ${r.label} (${r.tz})`;
      og.appendChild(opt);
    });
    sel.appendChild(og);
  }

  if (selectedId && list.some(r => r.id === selectedId)) {
    sel.value = selectedId;
  } else if (list.length) {
    sel.value = list[0].id;
  }
}

function renderState(state) {
  if (!state) return;
  currentState = state;
  const isEnabled = Boolean(state.enabled);
  const isAuto = state.mode !== 'manual';
  const tBtn = document.getElementById('btnToggleEnable');
  if (tBtn) {
    tBtn.classList.toggle('on', isEnabled);
    tBtn.textContent = isEnabled ? '已开启' : '已关闭';
  }
  const swSub = document.getElementById('swSub');
  if (swSub) {
    swSub.textContent = isEnabled
      ? (state.panelLinked ? '面板在线生效中 · 退出面板自动恢复本机' : '独立生效中 · 自动跳过大陆网站')
      : (state.panelOfflinePaused ? '面板已退出 · 已自动恢复本机默认环境' : '默认关闭 · 点击右侧或面板内开关启用');
  }
  document.getElementById('mainControls')?.classList.toggle('body-dim', !isEnabled);
  document.getElementById('btnModeAuto')?.classList.toggle('active', isAuto);
  document.getElementById('btnModeManual')?.classList.toggle('active', !isAuto);
  document.getElementById('manualPicker')?.classList.toggle('show', !isAuto);

  const sel = document.getElementById('regSelect');
  if (sel && (!sel.options.length)) {
    populateSelect('', state.regionId);
  } else if (sel && state.regionId) {
    sel.value = state.regionId;
  }

  document.getElementById('regionLabel').textContent = `[${state.country}] ${state.label || state.country}`;
  document.getElementById('tzVal').textContent = state.tz || '—';
  const geoEl = document.getElementById('geoVal');
  if (geoEl) {
    if (!isEnabled || state.geoMode === 'off') {
      geoEl.textContent = '未覆写';
    } else if (state.geoMode === 'block') {
      geoEl.textContent = '已拒绝位置请求';
    } else if (typeof state.geoLat === 'number' && typeof state.geoLon === 'number') {
      const ns = state.geoLat >= 0 ? 'N' : 'S';
      const ew = state.geoLon >= 0 ? 'E' : 'W';
      geoEl.textContent = `${Math.abs(state.geoLat).toFixed(3)}°${ns}, ${Math.abs(state.geoLon).toFixed(3)}°${ew}` + (state.geoCity ? ` · ${String(state.geoCity).split('·').pop().split(',')[0].trim()}` : '');
    } else {
      geoEl.textContent = '自动匹配出口城市坐标';
    }
  }
  document.getElementById('locVal').textContent = `${state.locale || '—'} (海外生效)`;
  document.getElementById('hdrVal').textContent = (state.acceptLang || '').split(';')[0] || '—';
  const osEl = document.getElementById('osVal');
  if (osEl) {
    osEl.textContent = !isEnabled
      ? '本机原生 (未覆盖)'
      : (state.tcpOs ? `已对齐出口 TCP 栈 (${state.tcpOs})` : '与本机一致 · 原生保持');
  }
  const panelEl = document.getElementById('panelVal');
  if (panelEl) {
    panelEl.textContent = state.panelLinked
      ? '面板在线 · 实时同步'
      : (state.panelOfflinePaused ? '面板未运行 · 自动恢复本机' : '独立联网识别中');
  }

  const clockEl = document.getElementById('clock');
  const absSec = (Math.abs(state.skewMs || 0) / 1000).toFixed(1);
  const dir = (state.skewMs || 0) >= 0 ? '快' : '慢';
  if (state.correctionMs) {
    clockEl.textContent = `已自动校正 (本机${dir} ${absSec}s)`;
  } else {
    clockEl.textContent = `原生单调时钟 (误差 ${absSec}s)`;
  }

  const badgeEl = document.getElementById('topBadge');
  const alertEl = document.getElementById('exitAlert');
  if (!isEnabled) {
    badgeEl.textContent = state.panelOfflinePaused ? '面板未运行 · 待机' : '已关闭';
    badgeEl.className = 'badge off';
    alertEl.style.display = 'none';
  } else if (state.unsupportedExit === 'CN') {
    badgeEl.textContent = '大陆直连 (CN)';
    badgeEl.className = 'badge warn';
    alertEl.style.display = 'block';
    alertEl.textContent = '检测到当前为大陆直连 (CN)，海外网页已暂用备用地区保护不泄露大陆环境；请开启海外代理节点。';
  } else if (state.claudeUnsupported) {
    badgeEl.textContent = `${state.country} · 已跟随 IP`;
    badgeEl.className = 'badge';
    alertEl.style.display = 'block';
    alertEl.textContent = `海外网站已统一跟随当前出口 (${state.country} · ${state.tz})；注：访问 Claude 官网建议切换美/日/韩/新/台/欧节点。`;
  } else {
    badgeEl.textContent = `${state.country} · ${isAuto ? (state.panelLinked ? '联动跟随' : '自动跟随') : '已锁定'}`;
    badgeEl.className = 'badge';
    alertEl.style.display = 'none';
  }
}

if (chrome?.privacy?.network?.webRTCIPHandlingPolicy) {
  chrome.privacy.network.webRTCIPHandlingPolicy.get({}, (details) => {
    const el = document.getElementById('rtc');
    if (el) el.textContent = details.value === 'disable_non_proxied_udp' ? '已强制防泄漏' : details.value;
  });
}

chrome.storage.local.get(['envState'], (res) => {
  if (res && res.envState) {
    populateSelect('', res.envState.regionId);
    renderState(res.envState);
  } else {
    populateSelect('', 'us-east');
  }
  chrome.runtime.sendMessage({ type: 'RECHECK_ENV' }, (reply) => {
    if (reply && reply.state) renderState(reply.state);
  });
});

document.getElementById('btnToggleEnable')?.addEventListener('click', () => {
  const nextEn = !(currentState && currentState.enabled);
  chrome.runtime.sendMessage({ type: 'TOGGLE_ENABLED', enabled: nextEn }, (reply) => {
    if (reply && reply.state) renderState(reply.state);
  });
});

document.getElementById('btnModeAuto')?.addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'SET_PREFS', mode: 'auto', regionId: currentState?.regionId || 'us-east' }, (reply) => {
    if (reply && reply.state) renderState(reply.state);
  });
});

document.getElementById('btnModeManual')?.addEventListener('click', () => {
  const rid = currentState?.regionId || 'us-east';
  populateSelect(document.getElementById('regSearch')?.value || '', rid);
  document.getElementById('manualPicker')?.classList.add('show');
  chrome.runtime.sendMessage({ type: 'SET_PREFS', mode: 'manual', regionId: rid }, (reply) => {
    if (reply && reply.state) renderState(reply.state);
  });
});

document.getElementById('regSearch')?.addEventListener('input', (e) => {
  populateSelect(e.target.value, currentState?.regionId || 'us-east');
});

document.getElementById('regSelect')?.addEventListener('change', (e) => {
  const rid = e.target.value;
  if (!rid) return;
  chrome.runtime.sendMessage({ type: 'SET_PREFS', mode: 'manual', regionId: rid }, (reply) => {
    if (reply && reply.state) renderState(reply.state);
  });
});

document.getElementById('recheckBtn')?.addEventListener('click', () => {
  const clockEl = document.getElementById('clock');
  if (clockEl) clockEl.textContent = '联网检测中...';
  chrome.runtime.sendMessage({ type: 'RECHECK_ENV' }, (reply) => {
    if (reply && reply.state) renderState(reply.state);
  });
});
