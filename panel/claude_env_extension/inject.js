(function setupClaudeEnv(initCfg) {
  'use strict';

  const REG_TABLE = [["America/Los_Angeles","en-US",["en-US","en"]],["America/Denver","en-US",["en-US","en"]],["America/Phoenix","en-US",["en-US","en"]],["America/Chicago","en-US",["en-US","en"]],["America/New_York","en-US",["en-US","en"]],["America/Anchorage","en-US",["en-US","en"]],["Pacific/Honolulu","en-US",["en-US","en"]],["America/Toronto","en-CA",["en-CA","en"]],["America/Winnipeg","en-CA",["en-CA","en"]],["America/Edmonton","en-CA",["en-CA","en"]],["America/Vancouver","en-CA",["en-CA","en"]],["America/Halifax","en-CA",["en-CA","en"]],["America/Mexico_City","es-MX",["es-MX","es","en-US","en"]],["America/Cancun","es-MX",["es-MX","es","en-US","en"]],["America/Tijuana","es-MX",["es-MX","es","en-US","en"]],["America/Godthab","kl-GL",["kl-GL","kl","en-US","en"]],["Atlantic/Bermuda","en-GB",["en-GB","en"]],["America/Guatemala","es-GT",["es-GT","es","en-US","en"]],["America/Belize","en-BZ",["en-BZ","en"]],["America/El_Salvador","es-SV",["es-SV","es","en-US","en"]],["America/Tegucigalpa","es-HN",["es-HN","es","en-US","en"]],["America/Managua","es-NI",["es-NI","es","en-US","en"]],["America/Costa_Rica","es-CR",["es-CR","es","en-US","en"]],["America/Panama","es-PA",["es-PA","es","en-US","en"]],["America/Nassau","en-US",["en-US","en"]],["America/Jamaica","en-JM",["en-JM","en"]],["America/Port-au-Prince","fr-HT",["fr-HT","fr","en-US","en"]],["America/Santo_Domingo","es-DO",["es-DO","es","en-US","en"]],["America/Puerto_Rico","es-PR",["es-PR","es","en-US","en"]],["America/Cayman","en-GB",["en-GB","en"]],["America/Grand_Turk","en-GB",["en-GB","en"]],["America/St_Thomas","en-US",["en-US","en"]],["America/Tortola","en-GB",["en-GB","en"]],["America/Barbados","en-GB",["en-GB","en"]],["America/Port_of_Spain","en-TT",["en-TT","en"]],["America/Antigua","en-GB",["en-GB","en"]],["America/St_Lucia","en-GB",["en-GB","en"]],["America/St_Vincent","en-GB",["en-GB","en"]],["America/Grenada","en-GB",["en-GB","en"]],["America/St_Kitts","en-GB",["en-GB","en"]],["America/Dominica","en-GB",["en-GB","en"]],["America/Aruba","nl-NL",["nl-NL","nl","en-US","en"]],["America/Curacao","nl-NL",["nl-NL","nl","en-US","en"]],["Asia/Tokyo","ja-JP",["ja-JP","ja","en-US","en"]],["Asia/Seoul","ko-KR",["ko-KR","ko","en-US","en"]],["Asia/Singapore","en-SG",["en-SG","en"]],["Asia/Taipei","zh-TW",["zh-TW","zh","en-US","en"]],["Asia/Hong_Kong","zh-HK",["zh-HK","zh-TW","en-US","en"]],["Asia/Macau","zh-MO",["zh-MO","zh-TW","en-US","en"]],["Asia/Ulaanbaatar","mn-MN",["mn-MN","mn","en-US","en"]],["Asia/Kuala_Lumpur","ms-MY",["ms-MY","ms","en-US","en"]],["Asia/Bangkok","th-TH",["th-TH","th","en-US","en"]],["Asia/Saigon","vi-VN",["vi-VN","vi","en-US","en"]],["Asia/Jakarta","id-ID",["id-ID","id","en-US","en"]],["Asia/Makassar","id-ID",["id-ID","id","en-US","en"]],["Asia/Jayapura","id-ID",["id-ID","id","en-US","en"]],["Asia/Manila","en-PH",["en-PH","en"]],["Asia/Phnom_Penh","km-KH",["km-KH","km","en-US","en"]],["Asia/Vientiane","lo-LA",["lo-LA","lo","en-US","en"]],["Asia/Rangoon","my-MM",["my-MM","my","en-US","en"]],["Asia/Brunei","ms-BN",["ms-BN","ms","en-US","en"]],["Asia/Dili","pt-PT",["pt-PT","pt","en-US","en"]],["Asia/Kolkata","en-IN",["en-IN","en"]],["Asia/Karachi","en-GB",["en-GB","en"]],["Asia/Dhaka","bn-BD",["bn-BD","bn","en-US","en"]],["Asia/Colombo","si-LK",["si-LK","si","en-US","en"]],["Asia/Katmandu","ne-NP",["ne-NP","ne","en-US","en"]],["Asia/Thimphu","dz-BT",["dz-BT","dz","en-US","en"]],["Indian/Maldives","dv-MV",["dv-MV","dv","en-US","en"]],["Asia/Almaty","ru-RU",["ru-RU","ru","en-US","en"]],["Asia/Aqtau","ru-RU",["ru-RU","ru","en-US","en"]],["Asia/Tashkent","uz-UZ",["uz-UZ","uz","en-US","en"]],["Asia/Bishkek","ky-KG",["ky-KG","ky","en-US","en"]],["Asia/Dushanbe","tg-TJ",["tg-TJ","tg","en-US","en"]],["Asia/Ashgabat","tk-TM",["tk-TM","tk","en-US","en"]],["Europe/London","en-GB",["en-GB","en"]],["Europe/Berlin","de-DE",["de-DE","de","en-US","en"]],["Europe/Paris","fr-FR",["fr-FR","fr","en-US","en"]],["Europe/Amsterdam","nl-NL",["nl-NL","nl","en-US","en"]],["Europe/Zurich","de-CH",["de-CH","de","en-US","en"]],["Europe/Dublin","en-IE",["en-IE","en"]],["Europe/Madrid","es-ES",["es-ES","es","en-US","en"]],["Atlantic/Canary","es-ES",["es-ES","es","en-US","en"]],["Europe/Rome","it-IT",["it-IT","it","en-US","en"]],["Europe/Lisbon","pt-PT",["pt-PT","pt","en-US","en"]],["Atlantic/Azores","pt-PT",["pt-PT","pt","en-US","en"]],["Europe/Vienna","de-AT",["de-AT","de","en-US","en"]],["Europe/Brussels","fr-BE",["fr-BE","fr","en-US","en"]],["Europe/Luxembourg","fr-LU",["fr-LU","fr","en-US","en"]],["Europe/Monaco","fr-MC",["fr-MC","fr","en-US","en"]],["Europe/Vaduz","de-LI",["de-LI","de","en-US","en"]],["Europe/Andorra","es-ES",["es-ES","es","en-US","en"]],["Europe/Gibraltar","en-GB",["en-GB","en"]],["Europe/San_Marino","it-IT",["it-IT","it","en-US","en"]],["Europe/Vatican","it-IT",["it-IT","it","en-US","en"]],["Europe/Malta","en-GB",["en-GB","en"]],["Europe/Stockholm","sv-SE",["sv-SE","sv","en-US","en"]],["Europe/Oslo","nb-NO",["nb-NO","nb","en-US","en"]],["Europe/Copenhagen","da-DK",["da-DK","da","en-US","en"]],["Europe/Helsinki","fi-FI",["fi-FI","fi","en-US","en"]],["Atlantic/Reykjavik","is-IS",["is-IS","is","en-US","en"]],["Atlantic/Faeroe","fo-FO",["fo-FO","fo","en-US","en"]],["Europe/Warsaw","pl-PL",["pl-PL","pl","en-US","en"]],["Europe/Prague","cs-CZ",["cs-CZ","cs","en-US","en"]],["Europe/Bratislava","sk-SK",["sk-SK","sk","en-US","en"]],["Europe/Budapest","hu-HU",["hu-HU","hu","en-US","en"]],["Europe/Bucharest","ro-RO",["ro-RO","ro","en-US","en"]],["Europe/Sofia","bg-BG",["bg-BG","bg","en-US","en"]],["Europe/Athens","el-GR",["el-GR","el","en-US","en"]],["Asia/Nicosia","el-GR",["el-GR","el","en-US","en"]],["Europe/Zagreb","hr-HR",["hr-HR","hr","en-US","en"]],["Europe/Ljubljana","sl-SI",["sl-SI","sl","en-US","en"]],["Europe/Belgrade","sr-RS",["sr-RS","sr","en-US","en"]],["Europe/Sarajevo","bs-BA",["bs-BA","bs","en-US","en"]],["Europe/Podgorica","sr-ME",["sr-ME","sr","en-US","en"]],["Europe/Skopje","mk-MK",["mk-MK","mk","en-US","en"]],["Europe/Tirane","sq-AL",["sq-AL","sq","en-US","en"]],["Europe/Chisinau","ro-MD",["ro-MD","ro","en-US","en"]],["Europe/Tallinn","et-EE",["et-EE","et","en-US","en"]],["Europe/Riga","lv-LV",["lv-LV","lv","en-US","en"]],["Europe/Vilnius","lt-LT",["lt-LT","lt","en-US","en"]],["Europe/Kiev","uk-UA",["uk-UA","uk","en-US","en"]],["Europe/Istanbul","tr-TR",["tr-TR","tr","en-US","en"]],["Asia/Dubai","ar-AE",["ar-AE","ar","en-US","en"]],["Asia/Riyadh","ar-SA",["ar-SA","ar","en-US","en"]],["Asia/Qatar","ar-QA",["ar-QA","ar","en-US","en"]],["Asia/Kuwait","ar-KW",["ar-KW","ar","en-US","en"]],["Asia/Bahrain","ar-BH",["ar-BH","ar","en-US","en"]],["Asia/Muscat","ar-OM",["ar-OM","ar","en-US","en"]],["Asia/Jerusalem","he-IL",["he-IL","he","en-US","en"]],["Asia/Hebron","ar-SA",["ar-SA","ar","en-US","en"]],["Asia/Amman","ar-JO",["ar-JO","ar","en-US","en"]],["Asia/Beirut","ar-LB",["ar-LB","ar","en-US","en"]],["Asia/Baghdad","ar-IQ",["ar-IQ","ar","en-US","en"]],["Asia/Aden","ar-YE",["ar-YE","ar","en-US","en"]],["Asia/Tbilisi","ka-GE",["ka-GE","ka","en-US","en"]],["Asia/Yerevan","hy-AM",["hy-AM","hy","en-US","en"]],["Asia/Baku","az-AZ",["az-AZ","az","en-US","en"]],["America/Sao_Paulo","pt-BR",["pt-BR","pt","en-US","en"]],["America/Manaus","pt-BR",["pt-BR","pt","en-US","en"]],["America/Buenos_Aires","es-AR",["es-AR","es","en-US","en"]],["America/Santiago","es-CL",["es-CL","es","en-US","en"]],["America/Bogota","es-CO",["es-CO","es","en-US","en"]],["America/Lima","es-PE",["es-PE","es","en-US","en"]],["America/Guayaquil","es-EC",["es-EC","es","en-US","en"]],["America/La_Paz","es-BO",["es-BO","es","en-US","en"]],["America/Asuncion","es-PY",["es-PY","es","en-US","en"]],["America/Montevideo","es-UY",["es-UY","es","en-US","en"]],["America/Guyana","en-GB",["en-GB","en"]],["America/Paramaribo","nl-NL",["nl-NL","nl","en-US","en"]],["America/Cayenne","fr-FR",["fr-FR","fr","en-US","en"]],["Atlantic/Stanley","en-GB",["en-GB","en"]],["Africa/Johannesburg","en-ZA",["en-ZA","en"]],["Africa/Cairo","ar-EG",["ar-EG","ar","en-US","en"]],["Africa/Casablanca","fr-MA",["fr-MA","fr","en-US","en"]],["Africa/Algiers","fr-FR",["fr-FR","fr","en-US","en"]],["Africa/Tunis","fr-FR",["fr-FR","fr","en-US","en"]],["Africa/Tripoli","ar-LY",["ar-LY","ar","en-US","en"]],["Africa/Lagos","en-GB",["en-GB","en"]],["Africa/Nairobi","en-GB",["en-GB","en"]],["Africa/Accra","en-GB",["en-GB","en"]],["Africa/Abidjan","fr-CI",["fr-CI","fr","en-US","en"]],["Africa/Dakar","fr-SN",["fr-SN","fr","en-US","en"]],["Africa/Douala","fr-CM",["fr-CM","fr","en-US","en"]],["Africa/Addis_Ababa","am-ET",["am-ET","am","en-US","en"]],["Africa/Dar_es_Salaam","en-GB",["en-GB","en"]],["Africa/Kampala","en-GB",["en-GB","en"]],["Africa/Kigali","rw-RW",["rw-RW","rw","en-US","en"]],["Africa/Kinshasa","fr-CD",["fr-CD","fr","en-US","en"]],["Africa/Brazzaville","fr-FR",["fr-FR","fr","en-US","en"]],["Africa/Luanda","pt-PT",["pt-PT","pt","en-US","en"]],["Africa/Maputo","pt-PT",["pt-PT","pt","en-US","en"]],["Africa/Lusaka","en-GB",["en-GB","en"]],["Africa/Harare","en-ZW",["en-ZW","en"]],["Africa/Gaborone","en-GB",["en-GB","en"]],["Africa/Windhoek","en-GB",["en-GB","en"]],["Indian/Mauritius","en-GB",["en-GB","en"]],["Indian/Mahe","en-GB",["en-GB","en"]],["Indian/Antananarivo","fr-FR",["fr-FR","fr","en-US","en"]],["Indian/Reunion","fr-RE",["fr-RE","fr","en-US","en"]],["Africa/Khartoum","ar-SA",["ar-SA","ar","en-US","en"]],["Africa/Juba","en-GB",["en-GB","en"]],["Africa/Mogadishu","so-SO",["so-SO","so","en-US","en"]],["Africa/Djibouti","fr-FR",["fr-FR","fr","en-US","en"]],["Africa/Asmera","ti-ER",["ti-ER","ti","en-US","en"]],["Africa/Bamako","fr-ML",["fr-ML","fr","en-US","en"]],["Africa/Ouagadougou","fr-FR",["fr-FR","fr","en-US","en"]],["Africa/Niamey","fr-FR",["fr-FR","fr","en-US","en"]],["Africa/Ndjamena","fr-FR",["fr-FR","fr","en-US","en"]],["Africa/Conakry","fr-FR",["fr-FR","fr","en-US","en"]],["Africa/Freetown","en-GB",["en-GB","en"]],["Africa/Monrovia","en-US",["en-US","en"]],["Africa/Lome","fr-FR",["fr-FR","fr","en-US","en"]],["Africa/Porto-Novo","fr-FR",["fr-FR","fr","en-US","en"]],["Africa/Libreville","fr-FR",["fr-FR","fr","en-US","en"]],["Africa/Malabo","es-ES",["es-ES","es","en-US","en"]],["Africa/Bangui","fr-FR",["fr-FR","fr","en-US","en"]],["Africa/Banjul","en-GB",["en-GB","en"]],["Africa/Bissau","pt-PT",["pt-PT","pt","en-US","en"]],["Atlantic/Cape_Verde","pt-PT",["pt-PT","pt","en-US","en"]],["Africa/Sao_Tome","pt-PT",["pt-PT","pt","en-US","en"]],["Africa/Nouakchott","ar-SA",["ar-SA","ar","en-US","en"]],["Africa/Bujumbura","fr-FR",["fr-FR","fr","en-US","en"]],["Africa/Blantyre","en-GB",["en-GB","en"]],["Africa/Maseru","en-GB",["en-GB","en"]],["Africa/Mbabane","en-GB",["en-GB","en"]],["Australia/Sydney","en-AU",["en-AU","en"]],["Australia/Melbourne","en-AU",["en-AU","en"]],["Australia/Brisbane","en-AU",["en-AU","en"]],["Australia/Adelaide","en-AU",["en-AU","en"]],["Australia/Perth","en-AU",["en-AU","en"]],["Australia/Darwin","en-AU",["en-AU","en"]],["Pacific/Auckland","en-NZ",["en-NZ","en"]],["Pacific/Fiji","en-GB",["en-GB","en"]],["Pacific/Port_Moresby","en-GB",["en-GB","en"]],["Pacific/Guam","en-US",["en-US","en"]],["Pacific/Saipan","en-US",["en-US","en"]],["Pacific/Pago_Pago","en-US",["en-US","en"]],["Pacific/Noumea","fr-FR",["fr-FR","fr","en-US","en"]],["Pacific/Tahiti","fr-FR",["fr-FR","fr","en-US","en"]],["Pacific/Apia","en-NZ",["en-NZ","en"]],["Pacific/Tongatapu","en-NZ",["en-NZ","en"]],["Pacific/Efate","en-GB",["en-GB","en"]],["Pacific/Guadalcanal","en-GB",["en-GB","en"]],["Pacific/Tarawa","en-GB",["en-GB","en"]],["Pacific/Palau","en-US",["en-US","en"]],["Pacific/Ponape","en-US",["en-US","en"]],["Pacific/Majuro","en-US",["en-US","en"]],["Pacific/Nauru","en-AU",["en-AU","en"]],["Pacific/Funafuti","en-GB",["en-GB","en"]],["Indian/Comoro","fr-KM",["fr-KM","fr","en-US","en"]]];
  let boot = initCfg;
  let hasPackedBits = false;
  let packedBits = 0;
  if (typeof globalThis.__gl_b === 'number') {
    hasPackedBits = true;
    packedBits = globalThis.__gl_b >>> 0;
    try { delete globalThis.__gl_b; } catch (_) {}
  }
  let fromPresetOnly = false;
  if (!boot && typeof globalThis.__gl_claude_preset__ === 'object' && globalThis.__gl_claude_preset__) {
    boot = Object.assign({}, globalThis.__gl_claude_preset__, { fromPresetOnly: true });
    fromPresetOnly = true;
    try { delete globalThis.__gl_claude_preset__; } catch (_) {}
  }
  if (!initCfg && hasPackedBits) {
    fromPresetOnly = false;
    const regIdx = packedBits & 0x1ff;
    if (regIdx === 0x1ff) {
      boot = { enabled: false, fromPresetOnly: false };
    } else {
      const neg = (packedBits >>> 9) & 1;
      const tenths = (packedBits >>> 10) & 0x3fff;
      const corr = (neg ? -1 : 1) * tenths * 100;
      const row = regIdx < REG_TABLE.length ? REG_TABLE[regIdx] : null;
      boot = {
        enabled: true,
        tz: row ? row[0] : ((boot && boot.tz) || 'America/New_York'),
        locale: row ? row[1] : ((boot && boot.locale) || 'en-US'),
        langs: row ? row[2] : ((boot && boot.langs) || ['en-US', 'en']),
        correctionMs: corr,
        fromPresetOnly: false
      };
    }
  }

  // 大陆网站与本机局域网直连白名单：直接原样放行，保持本机原始时区、时间与中文环境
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

  const isMainlandOrLocalHost = (rawHost) => {
    const h = String(rawHost || '').trim().toLowerCase().replace(/\.$/, '');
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
    return false;
  };

  const NATIVE_OS_ROOT_SET = new Set([
    'microsoft.com', 'visualstudio.com', 'windows.com', 'office.com', 'live.com',
    'apple.com', 'icloud.com', 'steampowered.com', 'steamcommunity.com', 'epicgames.com',
    'nvidia.com', 'amd.com', 'docker.com', 'jetbrains.com', 'zoom.us', 'zoom.com',
    'slack.com', 'discord.com', 'telegram.org', 'nodejs.org', 'python.org',
    'git-scm.com', '7-zip.org', 'videolan.org', 'obsproject.com'
  ]);

  const isNativeOsHost = (rawHost) => {
    let cur = String(rawHost || '').trim().toLowerCase().replace(/\.$/, '');
    while (cur) {
      if (NATIVE_OS_ROOT_SET.has(cur)) return true;
      const idx = cur.indexOf('.');
      if (idx < 0) break;
      cur = cur.slice(idx + 1);
    }
    return false;
  };

  let osSpoofAllowed = true;
  try {
    const loc = globalThis.location;
    if (loc) {
      const proto = String(loc.protocol || '').toLowerCase();
      if (proto === 'file:' || proto === 'chrome:' || proto === 'chrome-extension:' || proto === 'moz-extension:' || proto === 'edge:' || proto === 'devtools:') return;
      let effHost = String(loc.hostname || '').toLowerCase();
      const isGlCompanion = (effHost === '127.0.0.1' && /^\/[0-9a-f]{48}\/(?:start|browser\.html)?$/.test(String(loc.pathname || '')));
      if (!effHost && typeof globalThis.origin === 'string' && globalThis.origin && globalThis.origin !== 'null') {
        try { effHost = new URL(globalThis.origin).hostname.toLowerCase(); } catch (_) {}
      }
      if (!effHost && typeof document !== 'undefined' && document && document.referrer) {
        try { effHost = new URL(document.referrer).hostname.toLowerCase(); } catch (_) {}
      }
      if (!isGlCompanion && effHost && isMainlandOrLocalHost(effHost)) return;
      if (!isGlCompanion && effHost && isNativeOsHost(effHost)) osSpoofAllowed = false;
    }
  } catch (_) {}

  // 零全局变量幂等握手：静态 content_scripts 与动态 scripting 同时存在时绝不重复包裹，且动态位图/实时配置优先于静态缓存预设
  if (typeof document !== 'undefined' && document && typeof document.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
    try {
      const probeEv = new CustomEvent('__claude_env_sync__', {
        cancelable: true,
        detail: JSON.stringify(boot || { fromPresetOnly: true })
      });
      if (document.dispatchEvent(probeEv) === false) {
        return;
      }
    } catch (_) {}
  }

  let hasLiveConfig = !fromPresetOnly && Boolean(boot);
  let origHostTz = 'UTC';
  try { origHostTz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch (_) {}
  const origHostLocale = (typeof navigator !== 'undefined' && navigator.language) ? navigator.language : 'en-US';
  const origHostLangs = (typeof navigator !== 'undefined' && Array.isArray(navigator.languages) && navigator.languages.length)
    ? Array.from(navigator.languages) : [origHostLocale];
  let spoofActive = Boolean(boot && boot.enabled === true && boot.tzSpoofEnabled !== false && boot.tz);
  let geoOnlyActive = Boolean(boot && boot.enabled === true && (boot.geoMode === 'custom' || boot.geoMode === 'block'));
  let activeTz = (boot && boot.tz) || origHostTz;
  let activeLocale = (boot && boot.locale) || origHostLocale;
  let activeLangs = Object.freeze(Array.isArray(boot && boot.langs) && boot.langs.length
    ? boot.langs.slice() : origHostLangs);
  let activeOs = (boot && typeof boot.tcpOs === 'string') ? boot.tcpOs : '';
  let clockCorrectionMs = (boot && typeof boot.correctionMs === 'number' && isFinite(boot.correctionMs))
    ? Math.round(boot.correctionMs) : 0;

  // AI 虚拟定位（HTML5 Geolocation + Permissions API 零 Wi-Fi BSSID 泄露仿真）
  const TZ_COORDS = {
    'America/Los_Angeles': [37.7749, -122.4194], 'America/Denver': [39.7392, -104.9903],
    'America/Phoenix': [33.4484, -112.0740], 'America/Chicago': [41.8781, -87.6298],
    'America/New_York': [40.7128, -74.0060], 'America/Anchorage': [61.2181, -149.9003],
    'Pacific/Honolulu': [21.3069, -157.8583], 'America/Toronto': [43.6532, -79.3832],
    'America/Winnipeg': [49.8951, -97.1384], 'America/Edmonton': [53.5461, -113.4938],
    'America/Vancouver': [49.2827, -123.1207], 'America/Halifax': [44.6488, -63.5752],
    'America/Mexico_City': [19.4326, -99.1332], 'America/Sao_Paulo': [-23.5505, -46.6333],
    'America/Buenos_Aires': [-34.6037, -58.3816], 'America/Santiago': [-33.4489, -70.6693],
    'America/Bogota': [4.7110, -74.0721], 'America/Lima': [-12.0464, -77.0428],
    'Europe/London': [51.5074, -0.1278], 'Europe/Dublin': [53.3498, -6.2603],
    'Europe/Lisbon': [38.7223, -9.1393], 'Europe/Madrid': [40.4168, -3.7038],
    'Europe/Paris': [48.8566, 2.3522], 'Europe/Brussels': [50.8503, 4.3517],
    'Europe/Amsterdam': [52.3676, 4.9041], 'Europe/Berlin': [50.1109, 8.6821],
    'Europe/Zurich': [47.3769, 8.5417], 'Europe/Vienna': [48.2082, 16.3738],
    'Europe/Rome': [45.4642, 9.1900], 'Europe/Stockholm': [59.3293, 18.0686],
    'Europe/Oslo': [59.9139, 10.7522], 'Europe/Copenhagen': [55.6761, 12.5683],
    'Europe/Helsinki': [60.1699, 24.9384], 'Europe/Warsaw': [52.2297, 21.0122],
    'Europe/Prague': [50.0755, 14.4378], 'Europe/Budapest': [47.4979, 19.0402],
    'Europe/Bucharest': [44.4268, 26.1025], 'Europe/Athens': [37.9838, 23.7275],
    'Europe/Istanbul': [41.0082, 28.9784], 'Asia/Tokyo': [35.6762, 139.6503],
    'Asia/Seoul': [37.5665, 126.9780], 'Asia/Singapore': [1.3521, 103.8198],
    'Asia/Taipei': [25.0330, 121.5654], 'Asia/Hong_Kong': [22.3193, 114.1694],
    'Asia/Kuala_Lumpur': [3.1390, 101.6869], 'Asia/Bangkok': [13.7563, 100.5018],
    'Asia/Saigon': [10.8231, 106.6297], 'Asia/Ho_Chi_Minh': [10.8231, 106.6297],
    'Asia/Jakarta': [-6.2088, 106.8456], 'Asia/Manila': [14.5995, 120.9842],
    'Asia/Kolkata': [19.0760, 72.8777], 'Asia/Dubai': [25.2048, 55.2708],
    'Asia/Riyadh': [24.7136, 46.6753], 'Asia/Jerusalem': [32.0853, 34.7818],
    'Australia/Sydney': [-33.8688, 151.2093], 'Australia/Melbourne': [-37.8136, 144.9631],
    'Australia/Brisbane': [-27.4705, 153.0260], 'Australia/Perth': [-31.9505, 115.8605],
    'Pacific/Auckland': [-36.8485, 174.7633], 'Africa/Johannesburg': [-26.2041, 28.0473],
    'Africa/Cairo': [30.0444, 31.2357], 'Africa/Lagos': [6.5244, 3.3792],
    'Africa/Nairobi': [-1.2921, 36.8219]
  };
  let geoMode = (boot && typeof boot.geoMode === 'string') ? boot.geoMode : 'auto';
  let geoCustom = Boolean(boot && boot.geoCustom === true);
  let geoLat = (boot && typeof boot.geoLat === 'number' && isFinite(boot.geoLat)) ? boot.geoLat : null;
  let geoLon = (boot && typeof boot.geoLon === 'number' && isFinite(boot.geoLon)) ? boot.geoLon : null;
  let geoAcc = (boot && typeof boot.geoAccuracy === 'number' && isFinite(boot.geoAccuracy) && boot.geoAccuracy > 0) ? boot.geoAccuracy : 21.8;
  const geoSessionHash = (() => {
    const seedStr = (typeof location !== 'undefined' && location.hostname ? location.hostname : 'gl') + '|' + activeTz;
    let h = 2166136261 >>> 0;
    for (let i = 0; i < seedStr.length; i++) {
      h ^= seedStr.charCodeAt(i);
      h = Math.imul(h, 16777619) >>> 0;
    }
    return h;
  })();
  const geoWatchers = new Map();
  let nextGeoWatchId = 1;
  let notifyGeoWatchers = () => {};

  const OrigDate = Date;
  const OrigIntl = Intl;
  const OrigDateTimeFormat = Intl.DateTimeFormat;
  const origFnToString = Function.prototype.toString;
  const origDefineProperty = Object.defineProperty;
  const origGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;

  const nativeStrings = new WeakMap();
  const cloak = (fn, nativeStr) => {
    nativeStrings.set(fn, nativeStr);
    return fn;
  };

  const wrappedToString = {
    toString() {
      if (typeof this === 'function' && nativeStrings.has(this)) {
        return nativeStrings.get(this);
      }
      return origFnToString.call(this);
    }
  }.toString;
  cloak(wrappedToString, origFnToString.call(origFnToString));
  try {
    origDefineProperty(Function.prototype, 'toString', {
      value: wrappedToString,
      writable: true,
      enumerable: false,
      configurable: true
    });
  } catch (_) {}

  const origGetTime = OrigDate.prototype.getTime;
  const origSetTime = OrigDate.prototype.setTime;
  const origGetTimezoneOffset = OrigDate.prototype.getTimezoneOffset;
  const origGetUTCFullYear = OrigDate.prototype.getUTCFullYear;
  const origGetUTCMonth = OrigDate.prototype.getUTCMonth;
  const origGetUTCDate = OrigDate.prototype.getUTCDate;
  const origGetUTCDay = OrigDate.prototype.getUTCDay;
  const origGetUTCHours = OrigDate.prototype.getUTCHours;
  const origGetUTCMinutes = OrigDate.prototype.getUTCMinutes;
  const origGetUTCSeconds = OrigDate.prototype.getUTCSeconds;
  const origGetUTCMilliseconds = OrigDate.prototype.getUTCMilliseconds;
  const origDateUTC = OrigDate.UTC;
  const origDateParse = OrigDate.parse;
  const origDateNow = OrigDate.now;

  let fmtCacheKey = '';
  let partsFmt = null;
  let tzLongFmt = null;
  const offsetHourCache = new Map();

  const ensureFormatters = () => {
    const key = activeTz + '|' + activeLocale;
    if (key === fmtCacheKey && partsFmt && tzLongFmt) return;
    fmtCacheKey = key;
    offsetHourCache.clear();
    try {
      partsFmt = new OrigDateTimeFormat('en-US', {
        timeZone: activeTz,
        year: 'numeric', month: '2-digit', day: '2-digit',
        hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23'
      });
    } catch (_) {
      partsFmt = new OrigDateTimeFormat('en-US', {
        timeZone: 'UTC', year: 'numeric', month: '2-digit', day: '2-digit',
        hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23'
      });
    }
    try {
      tzLongFmt = new OrigDateTimeFormat(activeLocale, { timeZone: activeTz, timeZoneName: 'long' });
    } catch (_) {
      tzLongFmt = new OrigDateTimeFormat('en-US', { timeZone: 'UTC', timeZoneName: 'long' });
    }
  };

  const decodePackedBits = (bits) => {
    const regIdx = bits & 0x1ff;
    if (regIdx === 0x1ff) {
      return { enabled: false, fromPresetOnly: false };
    }
    const neg = (bits >>> 9) & 1;
    const tenths = (bits >>> 10) & 0x3fff;
    const corr = (neg ? -1 : 1) * tenths * 100;
    const row = regIdx < REG_TABLE.length ? REG_TABLE[regIdx] : null;
    return {
      enabled: true,
      tz: row ? row[0] : 'America/New_York',
      locale: row ? row[1] : 'en-US',
      langs: row ? row[2] : ['en-US', 'en'],
      correctionMs: corr,
      fromPresetOnly: false
    };
  };

  const applyNewConfig = (cfg) => {
    if (!cfg || typeof cfg !== 'object') return;
    if (typeof cfg.__packedBits === 'number') {
      cfg = decodePackedBits(cfg.__packedBits >>> 0);
    }
    if (cfg.fromPresetOnly && hasLiveConfig) return;
    if (!cfg.fromPresetOnly) hasLiveConfig = true;
    if (typeof cfg.enabled === 'boolean') {
      spoofActive = Boolean(cfg.enabled && cfg.tzSpoofEnabled !== false && (cfg.tz || activeTz));
      geoOnlyActive = Boolean(cfg.enabled && (cfg.geoMode === 'custom' || cfg.geoMode === 'block' || geoMode === 'custom' || geoMode === 'block'));
    }
    if (typeof cfg.tz === 'string' && cfg.tz) activeTz = cfg.tz;
    if (typeof cfg.locale === 'string' && cfg.locale) activeLocale = cfg.locale;
    if (Array.isArray(cfg.langs) && cfg.langs.length) {
      activeLangs = Object.freeze(cfg.langs.map(String));
    }
    if (typeof cfg.tcpOs === 'string') {
      activeOs = cfg.tcpOs;
    }
    let geoChanged = false;
    if (typeof cfg.geoMode === 'string' && cfg.geoMode) {
      if (cfg.geoMode !== geoMode) { geoMode = cfg.geoMode; geoChanged = true; }
    }
    if (typeof cfg.geoCustom === 'boolean') {
      geoCustom = cfg.geoCustom;
    }
    if (typeof cfg.geoLat === 'number' && isFinite(cfg.geoLat) && typeof cfg.geoLon === 'number' && isFinite(cfg.geoLon)) {
      if (cfg.geoLat !== geoLat || cfg.geoLon !== geoLon) {
        geoLat = cfg.geoLat;
        geoLon = cfg.geoLon;
        geoChanged = true;
      }
    }
    if (typeof cfg.geoAccuracy === 'number' && isFinite(cfg.geoAccuracy) && cfg.geoAccuracy > 0) {
      geoAcc = cfg.geoAccuracy;
    }
    if (typeof cfg.correctionMs === 'number' && isFinite(cfg.correctionMs)) {
      const nextCorr = Math.round(cfg.correctionMs);
      // 同一页面生命周期内：若首帧已锁定过补偿值则保持单调不跳秒；若从关闭热切换到开启（原补偿为 0）或相差超 60s 则立即应用
      if (clockCorrectionMs === 0 || nextCorr === 0 || Math.abs(nextCorr - clockCorrectionMs) >= 60000) {
        clockCorrectionMs = nextCorr;
      }
    }
    ensureFormatters();
    if (geoChanged) notifyGeoWatchers();
  };

  ensureFormatters();

  const getTzLongName = (epochMs) => {
    ensureFormatters();
    try {
      const parts = tzLongFmt.formatToParts(epochMs);
      for (let i = 0; i < parts.length; i++) {
        if (parts[i].type === 'timeZoneName') return parts[i].value;
      }
    } catch (_) {}
    return activeTz;
  };

  const computeOffsetMinutesUncached = (epochMs) => {
    ensureFormatters();
    try {
      const p = partsFmt.formatToParts(epochMs);
      let y = 0, m = 0, d = 0, hr = 0, mn = 0, sc = 0;
      for (let i = 0; i < p.length; i++) {
        const t = p[i].type, v = +p[i].value;
        if (t === 'year') y = v;
        else if (t === 'month') m = v;
        else if (t === 'day') d = v;
        else if (t === 'hour') hr = (v === 24 ? 0 : v);
        else if (t === 'minute') mn = v;
        else if (t === 'second') sc = v;
      }
      const wallUtc = origDateUTC(y, m - 1, d, hr, mn, sc);
      const baseSec = Math.floor(epochMs / 1000) * 1000;
      const diffMin = Math.round((baseSec - wallUtc) / 60000);
      return diffMin === 0 ? 0 : diffMin;
    } catch (_) {
      return 0;
    }
  };

  const getTargetOffsetMinutes = (epochMs) => {
    if (Number.isNaN(epochMs)) return NaN;
    const bucket = Math.floor(epochMs / 900000);
    if (offsetHourCache.has(bucket)) return offsetHourCache.get(bucket);
    const off = computeOffsetMinutesUncached(epochMs);
    if (offsetHourCache.size > 512) offsetHourCache.clear();
    offsetHourCache.set(bucket, off);
    return off;
  };

  const wallUtcToEpoch = (wallUtc) => {
    if (Number.isNaN(wallUtc)) return NaN;
    const off1 = getTargetOffsetMinutes(wallUtc);
    const guess1 = wallUtc + off1 * 60000;
    const off2 = getTargetOffsetMinutes(guess1);
    return wallUtc + off2 * 60000;
  };

  const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const pad2 = (n) => (n < 10 ? '0' + n : '' + n);
  const padYear = (y) => (y < 0 ? '-' + String(Math.abs(y)).padStart(4, '0') : String(y).padStart(4, '0'));
  const formatGmtOffset = (offMin) => {
    const total = -offMin;
    const sign = total >= 0 ? '+' : '-';
    const abs = Math.abs(total);
    return 'GMT' + sign + pad2(Math.floor(abs / 60)) + pad2(abs % 60);
  };

  const hasExplicitZone = (str) => /(?:Z|[+-]\d{2}:?\d{2}|GMT|UTC|\([A-Za-z\s]+\))\s*$/i.test(str.trim());

  const parseInTargetTz = (str) => {
    const s = String(str);
    const parsed = origDateParse(s);
    if (Number.isNaN(parsed)) return NaN;
    if (hasExplicitZone(s)) return parsed;
    if (/^\s*[+-]?\d{4,6}-\d{2}(?:-\d{2})?\s*$/.test(s)) return parsed;
    const hostOff = origGetTimezoneOffset.call(new OrigDate(parsed));
    const wallUtc = parsed - hostOff * 60000;
    return wallUtcToEpoch(wallUtc);
  };

  const constructMultiArg = (args) => {
    const y = Number(args[0]);
    const m = Number(args[1]);
    const d = args.length >= 3 ? Number(args[2]) : 1;
    const hr = args.length >= 4 ? Number(args[3]) : 0;
    const mn = args.length >= 5 ? Number(args[4]) : 0;
    const sc = args.length >= 6 ? Number(args[5]) : 0;
    const ms = args.length >= 7 ? Number(args[6]) : 0;
    if ([y, m, d, hr, mn, sc, ms].some(Number.isNaN)) return NaN;
    return wallUtcToEpoch(origDateUTC(y, m, d, hr, mn, sc, ms));
  };

  const WrappedDate = function Date(...args) {
    if (!spoofActive) {
      if (!new.target) return OrigDate();
      return new OrigDate(...args);
    }
    if (!new.target) return new WrappedDate().toString();
    if (args.length === 0) return new OrigDate(origDateNow() + clockCorrectionMs);
    if (args.length === 1) {
      const a0 = args[0];
      if (a0 instanceof OrigDate) return new OrigDate(origGetTime.call(a0));
      const prim = (typeof a0 === 'object' && a0 !== null) ? a0.valueOf() : a0;
      return typeof prim === 'string' ? new OrigDate(parseInTargetTz(prim)) : new OrigDate(prim);
    }
    return new OrigDate(constructMultiArg(args));
  };

  origDefineProperty(WrappedDate, 'length', { value: 7, writable: false, enumerable: false, configurable: true });
  origDefineProperty(WrappedDate, 'name', { value: 'Date', writable: false, enumerable: false, configurable: true });
  origDefineProperty(WrappedDate, 'prototype', { value: OrigDate.prototype, writable: false, enumerable: false, configurable: false });
  origDefineProperty(OrigDate.prototype, 'constructor', { value: WrappedDate, writable: true, enumerable: false, configurable: true });

  const wrappedParse = { parse(string) { return spoofActive ? parseInTargetTz(string) : origDateParse(string); } }.parse;
  cloak(wrappedParse, origFnToString.call(origDateParse));
  const wrappedNow = { now() { return spoofActive ? (origDateNow() + clockCorrectionMs) : origDateNow(); } }.now;
  cloak(wrappedNow, origFnToString.call(origDateNow));

  origDefineProperty(WrappedDate, 'now', { value: wrappedNow, writable: true, enumerable: false, configurable: true });
  origDefineProperty(WrappedDate, 'UTC', { value: origDateUTC, writable: true, enumerable: false, configurable: true });
  origDefineProperty(WrappedDate, 'parse', { value: wrappedParse, writable: true, enumerable: false, configurable: true });
  cloak(WrappedDate, origFnToString.call(OrigDate));

  const getShifted = (self) => {
    const t = origGetTime.call(self);
    if (Number.isNaN(t)) return null;
    const off = getTargetOffsetMinutes(t);
    return { t, off, sd: new OrigDate(t - off * 60000) };
  };

  const setShifted = (self, mutator) => {
    const t = origGetTime.call(self);
    if (Number.isNaN(t)) return NaN;
    const off = getTargetOffsetMinutes(t);
    const sd = new OrigDate(t - off * 60000);
    const wallUtc = mutator(sd);
    if (Number.isNaN(wallUtc)) return origSetTime.call(self, NaN);
    return origSetTime.call(self, wallUtcToEpoch(wallUtc));
  };

  const protoOverrides = {
    getTimezoneOffset() {
      const t = origGetTime.call(this);
      return Number.isNaN(t) ? NaN : getTargetOffsetMinutes(t);
    },
    getFullYear() { const s = getShifted(this); return s ? origGetUTCFullYear.call(s.sd) : NaN; },
    getYear() { const s = getShifted(this); return s ? origGetUTCFullYear.call(s.sd) - 1900 : NaN; },
    getMonth() { const s = getShifted(this); return s ? origGetUTCMonth.call(s.sd) : NaN; },
    getDate() { const s = getShifted(this); return s ? origGetUTCDate.call(s.sd) : NaN; },
    getDay() { const s = getShifted(this); return s ? origGetUTCDay.call(s.sd) : NaN; },
    getHours() { const s = getShifted(this); return s ? origGetUTCHours.call(s.sd) : NaN; },
    getMinutes() { const s = getShifted(this); return s ? origGetUTCMinutes.call(s.sd) : NaN; },
    getSeconds() { const s = getShifted(this); return s ? origGetUTCSeconds.call(s.sd) : NaN; },
    getMilliseconds() {
      const t = origGetTime.call(this);
      return Number.isNaN(t) ? NaN : origGetUTCMilliseconds.call(this);
    },
    setMilliseconds(ms) { return setShifted(this, (sd) => sd.setUTCMilliseconds(ms)); },
    setSeconds(sec, ...rest) { return setShifted(this, (sd) => sd.setUTCSeconds(sec, ...rest)); },
    setMinutes(min, ...rest) { return setShifted(this, (sd) => sd.setUTCMinutes(min, ...rest)); },
    setHours(hr, ...rest) { return setShifted(this, (sd) => sd.setUTCHours(hr, ...rest)); },
    setDate(date) { return setShifted(this, (sd) => sd.setUTCDate(date)); },
    setMonth(month, ...rest) { return setShifted(this, (sd) => sd.setUTCMonth(month, ...rest)); },
    setFullYear(year, ...rest) {
      const t = origGetTime.call(this);
      if (Number.isNaN(t)) {
        const base = new OrigDate(0);
        const wallUtc = base.setUTCFullYear(year, ...rest);
        return origSetTime.call(this, wallUtcToEpoch(wallUtc));
      }
      return setShifted(this, (sd) => sd.setUTCFullYear(year, ...rest));
    },
    toDateString() {
      const s = getShifted(this);
      if (!s) return 'Invalid Date';
      return DAYS[origGetUTCDay.call(s.sd)] + ' ' +
             MONTHS[origGetUTCMonth.call(s.sd)] + ' ' +
             pad2(origGetUTCDate.call(s.sd)) + ' ' +
             padYear(origGetUTCFullYear.call(s.sd));
    },
    toTimeString() {
      const s = getShifted(this);
      if (!s) return 'Invalid Date';
      return pad2(origGetUTCHours.call(s.sd)) + ':' +
             pad2(origGetUTCMinutes.call(s.sd)) + ':' +
             pad2(origGetUTCSeconds.call(s.sd)) + ' ' +
             formatGmtOffset(s.off) + ' (' + getTzLongName(s.t) + ')';
    },
    toString() {
      const s = getShifted(this);
      if (!s) return 'Invalid Date';
      return DAYS[origGetUTCDay.call(s.sd)] + ' ' +
             MONTHS[origGetUTCMonth.call(s.sd)] + ' ' +
             pad2(origGetUTCDate.call(s.sd)) + ' ' +
             padYear(origGetUTCFullYear.call(s.sd)) + ' ' +
             pad2(origGetUTCHours.call(s.sd)) + ':' +
             pad2(origGetUTCMinutes.call(s.sd)) + ':' +
             pad2(origGetUTCSeconds.call(s.sd)) + ' ' +
             formatGmtOffset(s.off) + ' (' + getTzLongName(s.t) + ')';
    },
    toLocaleString(locales, options) {
      const t = origGetTime.call(this);
      if (Number.isNaN(t)) return 'Invalid Date';
      const loc = locales === undefined ? activeLocale : locales;
      const opts = options === undefined
        ? { year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: '2-digit', second: '2-digit', timeZone: activeTz }
        : (options && options.timeZone !== undefined ? options : Object.assign({}, options, { timeZone: activeTz }));
      return new OrigDateTimeFormat(loc, opts).format(t);
    },
    toLocaleDateString(locales, options) {
      const t = origGetTime.call(this);
      if (Number.isNaN(t)) return 'Invalid Date';
      const loc = locales === undefined ? activeLocale : locales;
      const opts = options === undefined
        ? { year: 'numeric', month: 'numeric', day: 'numeric', timeZone: activeTz }
        : (options && options.timeZone !== undefined ? options : Object.assign({}, options, { timeZone: activeTz }));
      return new OrigDateTimeFormat(loc, opts).format(t);
    },
    toLocaleTimeString(locales, options) {
      const t = origGetTime.call(this);
      if (Number.isNaN(t)) return 'Invalid Date';
      const loc = locales === undefined ? activeLocale : locales;
      const opts = options === undefined
        ? { hour: 'numeric', minute: '2-digit', second: '2-digit', timeZone: activeTz }
        : (options && options.timeZone !== undefined ? options : Object.assign({}, options, { timeZone: activeTz }));
      return new OrigDateTimeFormat(loc, opts).format(t);
    }
  };

  for (const key of Object.keys(protoOverrides)) {
    try {
      const origMethod = OrigDate.prototype[key];
      if (typeof origMethod === 'function') {
        const spoofFn = protoOverrides[key];
        const replacement = ({ [key](...a) { return spoofActive ? spoofFn.apply(this, a) : origMethod.apply(this, a); } })[key];
        cloak(replacement, origFnToString.call(origMethod));
        origDefineProperty(OrigDate.prototype, key, {
          value: replacement, writable: true, enumerable: false, configurable: true
        });
      }
    } catch (_) {}
  }

  try { globalThis.Date = WrappedDate; } catch (_) {}

  if (typeof Performance !== 'undefined' && Performance.prototype) {
    try {
      const toDesc = origGetOwnPropertyDescriptor(Performance.prototype, 'timeOrigin');
      if (toDesc && toDesc.configurable !== false && typeof toDesc.get === 'function') {
        const origToGet = toDesc.get;
        const holder = { get timeOrigin() { return spoofActive ? (origToGet.call(this) + clockCorrectionMs) : origToGet.call(this); } };
        const getter = origGetOwnPropertyDescriptor(holder, 'timeOrigin').get;
        cloak(getter, origFnToString.call(origToGet));
        origDefineProperty(Performance.prototype, 'timeOrigin', {
          get: getter, set: undefined, enumerable: toDesc.enumerable, configurable: true
        });
      }
    } catch (_) {}
  }

  if (typeof document !== 'undefined' && document && typeof document.addEventListener === 'function') {
    document.addEventListener('__claude_env_sync__', (e) => {
      e.stopImmediatePropagation();
      e.preventDefault();
      try {
        const parsed = typeof e.detail === 'string' ? JSON.parse(e.detail) : e.detail;
        applyNewConfig(parsed);
      } catch (_) {}
    }, true);
  }

  const wrapIntlCtor = (name, withTimeZone, requiresNew) => {
    const OrigCtor = OrigIntl[name];
    if (typeof OrigCtor !== 'function') return;

    const WrappedCtor = function (...args) {
      if (!spoofActive) return new.target ? new OrigCtor(...args) : OrigCtor(...args);
      if (requiresNew && !new.target) return OrigCtor(...args);
      const locales = args[0] === undefined ? activeLocale : args[0];
      let options = args[1];
      if (withTimeZone) {
        if (options === undefined) {
          options = { timeZone: activeTz };
        } else if (options !== null && (typeof options === 'object' || typeof options === 'function') && options.timeZone === undefined) {
          options = Object.assign({}, options, { timeZone: activeTz });
        }
      }
      if (new.target) return options === undefined ? new OrigCtor(locales) : new OrigCtor(locales, options);
      return options === undefined ? OrigCtor(locales) : OrigCtor(locales, options);
    };

    const lenDesc = origGetOwnPropertyDescriptor(OrigCtor, 'length');
    if (lenDesc) origDefineProperty(WrappedCtor, 'length', lenDesc);
    origDefineProperty(WrappedCtor, 'name', { value: name, writable: false, enumerable: false, configurable: true });
    origDefineProperty(WrappedCtor, 'prototype', { value: OrigCtor.prototype, writable: false, enumerable: false, configurable: false });
    origDefineProperty(OrigCtor.prototype, 'constructor', { value: WrappedCtor, writable: true, enumerable: false, configurable: true });

    if (typeof OrigCtor.supportedLocalesOf === 'function') {
      const origSupported = OrigCtor.supportedLocalesOf;
      const wrappedSupported = {
        supportedLocalesOf(locales, options) { return origSupported.call(OrigCtor, locales, options); }
      }.supportedLocalesOf;
      cloak(wrappedSupported, origFnToString.call(origSupported));
      origDefineProperty(WrappedCtor, 'supportedLocalesOf', {
        value: wrappedSupported, writable: true, enumerable: false, configurable: true
      });
    }

    cloak(WrappedCtor, origFnToString.call(OrigCtor));
    try {
      origDefineProperty(OrigIntl, name, {
        value: WrappedCtor, writable: true, enumerable: false, configurable: true
      });
    } catch (_) {}
  };

  wrapIntlCtor('DateTimeFormat', true, false);
  wrapIntlCtor('NumberFormat', false, false);
  wrapIntlCtor('Collator', false, false);
  wrapIntlCtor('PluralRules', false, true);
  wrapIntlCtor('RelativeTimeFormat', false, true);
  wrapIntlCtor('ListFormat', false, true);
  wrapIntlCtor('Segmenter', false, true);
  wrapIntlCtor('DisplayNames', false, true);

  try {
    const origNumToLocale = Number.prototype.toLocaleString;
    const wrappedNumToLocale = {
      toLocaleString(locales, options) {
        if (!spoofActive) return origNumToLocale.apply(this, arguments);
        return origNumToLocale.call(this, locales === undefined ? activeLocale : locales, options);
      }
    }.toLocaleString;
    cloak(wrappedNumToLocale, origFnToString.call(origNumToLocale));
    origDefineProperty(Number.prototype, 'toLocaleString', {
      value: wrappedNumToLocale, writable: true, enumerable: false, configurable: true
    });
  } catch (_) {}

  const patchNavigatorProto = (NavProto) => {
    if (!NavProto) return;
    try {
      const langDesc = origGetOwnPropertyDescriptor(NavProto, 'language');
      if (langDesc && langDesc.configurable !== false && typeof langDesc.get === 'function') {
        const origLangGet = langDesc.get;
        const getLang = { get language() { return spoofActive ? activeLocale : origLangGet.call(this); } };
        const getter = origGetOwnPropertyDescriptor(getLang, 'language').get;
        cloak(getter, origFnToString.call(origLangGet));
        origDefineProperty(NavProto, 'language', {
          get: getter, set: undefined, enumerable: true, configurable: true
        });
      }
    } catch (_) {}
    try {
      const langsDesc = origGetOwnPropertyDescriptor(NavProto, 'languages');
      if (langsDesc && langsDesc.configurable !== false && typeof langsDesc.get === 'function') {
        const origLangsGet = langsDesc.get;
        const getLangs = { get languages() { return spoofActive ? activeLangs : origLangsGet.call(this); } };
        const getter = origGetOwnPropertyDescriptor(getLangs, 'languages').get;
        cloak(getter, origFnToString.call(origLangsGet));
        origDefineProperty(NavProto, 'languages', {
          get: getter, set: undefined, enumerable: true, configurable: true
        });
      }
    } catch (_) {}
  };

  if (typeof Navigator !== 'undefined') patchNavigatorProto(Navigator.prototype);
  if (typeof WorkerNavigator !== 'undefined') patchNavigatorProto(WorkerNavigator.prototype);

  // 网页的后台线程（Worker）是另一个独立环境，上面的改动管不到，会读到电脑真实的时区和语言。
  // 网页用 blob 现做的后台线程：先放进同一套设置再运行。只在浏览器自己的时区语言和目标不一样时才动；
  // 任何一步不行都照原样放行，不影响网页。
  try {
    const OrigWorker = globalThis.Worker;
    const UrlCls = globalThis.URL;
    if (typeof OrigWorker === 'function' && UrlCls && typeof UrlCls.createObjectURL === 'function' && typeof Blob === 'function') {
      const selfSrc = origFnToString.call(setupClaudeEnv);
      const origCreateUrl = UrlCls.createObjectURL;
      const origRevokeUrl = UrlCls.revokeObjectURL;
      const OrigBlob = Blob;
      const later = globalThis.setTimeout;
      const blobByUrl = new Map();
      const TT = globalThis.trustedTypes;
      let ttPolicy = null;
      // 有的网站只收“受信任的地址”，网页给的是哪种就照样包成哪种
      const sameKind = (orig, u) => {
        if (!TT || typeof TT.isScriptURL !== 'function' || !TT.isScriptURL(orig)) return u;
        if (!ttPolicy) ttPolicy = TT.createPolicy('worker-url', { createScriptURL: (v) => v });
        return ttPolicy.createScriptURL(u);
      };
      const wrappedCreateUrl = {
        createObjectURL(obj) {
          const u = origCreateUrl.apply(this, arguments);
          try {
            if (obj instanceof OrigBlob && obj.size < 33554432 && !/^(?:image|video|audio|font)\//i.test(obj.type)) blobByUrl.set(u, obj);
          } catch (_) {}
          return u;
        }
      }.createObjectURL;
      const wrappedRevokeUrl = {
        revokeObjectURL(url) {
          try { blobByUrl.delete(String(url)); } catch (_) {}
          return origRevokeUrl.apply(this, arguments);
        }
      }.revokeObjectURL;
      cloak(wrappedCreateUrl, origFnToString.call(origCreateUrl));
      cloak(wrappedRevokeUrl, origFnToString.call(origRevokeUrl));
      const WrappedWorker = function Worker(...args) {
        if (!new.target) return OrigWorker(...args);
        const target = new.target === WrappedWorker ? OrigWorker : new.target;
        let blob = null;
        try {
          if (spoofActive && (activeTz !== origHostTz || activeLocale !== origHostLocale)) blob = blobByUrl.get(String(args[0]));
        } catch (_) {}
        if (blob) {
          try {
            const cfg = JSON.stringify({ enabled: true, tz: activeTz, locale: activeLocale, langs: activeLangs, correctionMs: clockCorrectionMs });
            const u = origCreateUrl.call(UrlCls, new OrigBlob(['try{(' + selfSrc + ')(' + cfg + ')}catch(_){}\n;', blob], { type: blob.type || 'text/javascript' }));
            const w = Reflect.construct(OrigWorker, [sameKind(args[0], u), ...args.slice(1)], target);
            later(() => { try { origRevokeUrl.call(UrlCls, u); } catch (_) {} }, 60000);
            return w;
          } catch (_) {}
        }
        return Reflect.construct(OrigWorker, args, target);
      };
      origDefineProperty(WrappedWorker, 'length', { value: OrigWorker.length, writable: false, enumerable: false, configurable: true });
      origDefineProperty(WrappedWorker, 'prototype', { value: OrigWorker.prototype, writable: false, enumerable: false, configurable: false });
      origDefineProperty(OrigWorker.prototype, 'constructor', { value: WrappedWorker, writable: true, enumerable: false, configurable: true });
      cloak(WrappedWorker, origFnToString.call(OrigWorker));
      origDefineProperty(UrlCls, 'createObjectURL', { value: wrappedCreateUrl, writable: true, enumerable: true, configurable: true });
      origDefineProperty(UrlCls, 'revokeObjectURL', { value: wrappedRevokeUrl, writable: true, enumerable: true, configurable: true });
      origDefineProperty(globalThis, 'Worker', { value: WrappedWorker, writable: true, enumerable: false, configurable: true });
    }
  } catch (_) {}

  // AI 虚拟定位拦截：Geolocation.prototype (getCurrentPosition / watchPosition / clearWatch) + Permissions.prototype.query
  const resolveVirtualCoords = () => {
    let baseLat = geoLat;
    let baseLon = geoLon;
    if (baseLat === null || baseLon === null) {
      const pair = TZ_COORDS[activeTz];
      if (pair) {
        baseLat = pair[0];
        baseLon = pair[1];
      } else if (activeTz.startsWith('Europe/')) {
        baseLat = 50.1109; baseLon = 8.6821;
      } else if (activeTz.startsWith('Asia/')) {
        baseLat = 35.6762; baseLon = 139.6503;
      } else if (activeTz.startsWith('Australia/') || activeTz.startsWith('Pacific/')) {
        baseLat = -33.8688; baseLon = 151.2093;
      } else {
        baseLat = 37.7749; baseLon = -122.4194;
      }
    }
    if (!geoCustom) {
      const jLat = (((geoSessionHash & 0xffff) / 65535) - 0.5) * 0.0024;
      const jLon = ((((geoSessionHash >>> 16) & 0xffff) / 65535) - 0.5) * 0.0024;
      baseLat = Math.round((baseLat + jLat) * 1000000) / 1000000;
      baseLon = Math.round((baseLon + jLon) * 1000000) / 1000000;
    }
    const acc = Math.round((geoAcc + ((geoSessionHash & 0xff) / 255) * 2.3) * 10) / 10;
    return { latitude: baseLat, longitude: baseLon, accuracy: acc };
  };

  const makeVirtualPosition = () => {
    const c = resolveVirtualCoords();
    const ts = origDateNow() + clockCorrectionMs;
    const coordsProto = (typeof GeolocationCoordinates !== 'undefined' && GeolocationCoordinates.prototype)
      ? GeolocationCoordinates.prototype : Object.prototype;
    const posProto = (typeof GeolocationPosition !== 'undefined' && GeolocationPosition.prototype)
      ? GeolocationPosition.prototype : Object.prototype;
    const coordsObj = Object.create(coordsProto);
    const coordFields = {
      latitude: c.latitude,
      longitude: c.longitude,
      altitude: null,
      accuracy: c.accuracy,
      altitudeAccuracy: null,
      heading: null,
      speed: null
    };
    for (const k of Object.keys(coordFields)) {
      origDefineProperty(coordsObj, k, { value: coordFields[k], enumerable: true, configurable: false, writable: false });
    }
    origDefineProperty(coordsObj, 'toJSON', {
      value: cloak(function toJSON() { return Object.assign({}, coordFields); }, 'function toJSON() { [native code] }'),
      enumerable: false, configurable: true, writable: true
    });
    const posObj = Object.create(posProto);
    origDefineProperty(posObj, 'coords', { value: coordsObj, enumerable: true, configurable: false, writable: false });
    origDefineProperty(posObj, 'timestamp', { value: ts, enumerable: true, configurable: false, writable: false });
    origDefineProperty(posObj, 'toJSON', {
      value: cloak(function toJSON() { return { coords: coordsObj.toJSON(), timestamp: ts }; }, 'function toJSON() { [native code] }'),
      enumerable: false, configurable: true, writable: true
    });
    return posObj;
  };

  const makeDeniedPositionError = () => {
    const errProto = (typeof GeolocationPositionError !== 'undefined' && GeolocationPositionError.prototype)
      ? GeolocationPositionError.prototype : Object.prototype;
    const e = Object.create(errProto);
    origDefineProperty(e, 'code', { value: 1, enumerable: true });
    origDefineProperty(e, 'message', { value: 'User denied Geolocation', enumerable: true });
    origDefineProperty(e, 'PERMISSION_DENIED', { value: 1, enumerable: true });
    origDefineProperty(e, 'POSITION_UNAVAILABLE', { value: 2, enumerable: true });
    origDefineProperty(e, 'TIMEOUT', { value: 3, enumerable: true });
    return e;
  };

  const hasValidCoords = () => (typeof geoLat === 'number' && isFinite(geoLat) && typeof geoLon === 'number' && isFinite(geoLon));

  notifyGeoWatchers = () => {
    if ((!(spoofActive || geoOnlyActive)) || geoMode === 'off' || geoMode === 'block' || (!geoCustom && !spoofActive)) return;
    geoWatchers.forEach((cb) => {
      if (typeof cb === 'function') {
        setTimeout(() => { try { cb(makeVirtualPosition()); } catch (_) {} }, 8);
      }
    });
  };

  const patchGeolocation = () => {
    const isGeoIntercepted = () => {
      if (geoMode === 'off') return false;
      if (geoMode === 'block') return Boolean(spoofActive || geoOnlyActive);
      if (geoMode === 'custom') return Boolean((spoofActive || geoOnlyActive) && hasValidCoords());
      return Boolean(spoofActive && (hasValidCoords() || Boolean(TZ_COORDS[activeTz])));
    };
    const GeoProto = (typeof Geolocation !== 'undefined' && Geolocation.prototype)
      || (typeof navigator !== 'undefined' && navigator.geolocation && Object.getPrototypeOf(navigator.geolocation));

    const buildGetCurrent = (origFn) => {
      const fn = {
        getCurrentPosition(success, error, options) {
          if (typeof success !== 'function') {
            throw new TypeError("Failed to execute 'getCurrentPosition' on 'Geolocation': 1 argument required, but only 0 present.");
          }
          if (!isGeoIntercepted()) {
            if (typeof origFn === 'function') return origFn.apply(this, arguments);
            if (typeof error === 'function') setTimeout(() => { try { error(makeDeniedPositionError()); } catch (_) {} }, 10);
            return;
          }
          if (geoMode === 'block') {
            if (typeof error === 'function') setTimeout(() => { try { error(makeDeniedPositionError()); } catch (_) {} }, 10);
            return;
          }
          setTimeout(() => { try { success(makeVirtualPosition()); } catch (_) {} }, 12);
        }
      }.getCurrentPosition;
      return cloak(fn, typeof origFn === 'function' ? origFnToString.call(origFn) : 'function getCurrentPosition() { [native code] }');
    };

    const buildWatch = (origFn) => {
      const fn = {
        watchPosition(success, error, options) {
          if (typeof success !== 'function') {
            throw new TypeError("Failed to execute 'watchPosition' on 'Geolocation': 1 argument required, but only 0 present.");
          }
          if (!isGeoIntercepted()) {
            if (typeof origFn === 'function') return origFn.apply(this, arguments);
            return 0;
          }
          const id = nextGeoWatchId++;
          if (geoMode === 'block') {
            if (typeof error === 'function') setTimeout(() => { try { error(makeDeniedPositionError()); } catch (_) {} }, 10);
            return id;
          }
          geoWatchers.set(id, success);
          setTimeout(() => {
            if (geoWatchers.has(id)) {
              try { success(makeVirtualPosition()); } catch (_) {}
            }
          }, 12);
          return id;
        }
      }.watchPosition;
      return cloak(fn, typeof origFn === 'function' ? origFnToString.call(origFn) : 'function watchPosition() { [native code] }');
    };

    const buildClear = (origFn) => {
      const fn = {
        clearWatch(watchId) {
          if (geoWatchers.has(watchId)) {
            geoWatchers.delete(watchId);
            return;
          }
          if (typeof origFn === 'function' && !isGeoIntercepted()) {
            return origFn.apply(this, arguments);
          }
        }
      }.clearWatch;
      return cloak(fn, typeof origFn === 'function' ? origFnToString.call(origFn) : 'function clearWatch() { [native code] }');
    };

    if (GeoProto) {
      try {
        origDefineProperty(GeoProto, 'getCurrentPosition', {
          value: buildGetCurrent(GeoProto.getCurrentPosition), writable: true, enumerable: true, configurable: true
        });
        origDefineProperty(GeoProto, 'watchPosition', {
          value: buildWatch(GeoProto.watchPosition), writable: true, enumerable: true, configurable: true
        });
        origDefineProperty(GeoProto, 'clearWatch', {
          value: buildClear(GeoProto.clearWatch), writable: true, enumerable: true, configurable: true
        });
      } catch (_) {}
    } else if (typeof Navigator !== 'undefined' && Navigator.prototype && !('geolocation' in Navigator.prototype)) {
      try {
        const fakeGeo = {
          getCurrentPosition: buildGetCurrent(null),
          watchPosition: buildWatch(null),
          clearWatch: buildClear(null)
        };
        const getGeo = { get geolocation() { return fakeGeo; } };
        const getter = origGetOwnPropertyDescriptor(getGeo, 'geolocation').get;
        cloak(getter, 'function get geolocation() { [native code] }');
        origDefineProperty(Navigator.prototype, 'geolocation', {
          get: getter, set: undefined, enumerable: true, configurable: true
        });
      } catch (_) {}
    }

    if (typeof Permissions !== 'undefined' && Permissions.prototype && typeof Permissions.prototype.query === 'function') {
      try {
        const origQuery = Permissions.prototype.query;
        const wrappedQuery = {
          query(desc) {
            if (isGeoIntercepted() && desc && desc.name === 'geolocation') {
              const targetState = geoMode === 'block' ? 'denied' : 'granted';
              return origQuery.call(this, desc).then((realStatus) => {
                try {
                  return new Proxy(realStatus, {
                    get(t, prop) {
                      if (prop === 'state') return targetState;
                      if (prop === 'name') return 'geolocation';
                      const v = Reflect.get(t, prop);
                      return typeof v === 'function' ? v.bind(t) : v;
                    }
                  });
                } catch (_) {
                  return { name: 'geolocation', state: targetState, onchange: null };
                }
              }, () => ({ name: 'geolocation', state: targetState, onchange: null }));
            }
            return origQuery.apply(this, arguments);
          }
        }.query;
        cloak(wrappedQuery, origFnToString.call(origQuery));
        origDefineProperty(Permissions.prototype, 'query', {
          value: wrappedQuery, writable: true, enumerable: true, configurable: true
        });
      } catch (_) {}
    }
  };
  patchGeolocation();

  // Chrome 144+ / 151+ TC39 Temporal.Now 时区同步拦截
  if (typeof Temporal !== 'undefined' && Temporal && Temporal.Now) {
    try {
      const TNow = Temporal.Now;
      if (typeof TNow.timeZoneId === 'function') {
        const origTzId = TNow.timeZoneId;
        const wrappedTzId = {
          timeZoneId() { return spoofActive ? activeTz : origTzId.apply(this, arguments); }
        }.timeZoneId;
        cloak(wrappedTzId, origFnToString.call(origTzId));
        origDefineProperty(TNow, 'timeZoneId', {
          value: wrappedTzId, writable: true, enumerable: false, configurable: true
        });
      }
      for (const mName of ['zonedDateTimeISO', 'plainDateTimeISO', 'plainDateISO', 'plainTimeISO']) {
        if (typeof TNow[mName] === 'function') {
          const origM = TNow[mName];
          const wrappedM = ({
            [mName](tzLike) {
              if (spoofActive && tzLike === undefined) {
                return origM.call(this, activeTz);
              }
              return origM.apply(this, arguments);
            }
          })[mName];
          cloak(wrappedM, origFnToString.call(origM));
          origDefineProperty(TNow, mName, {
            value: wrappedM, writable: true, enumerable: false, configurable: true
          });
        }
      }
    } catch (_) {}
  }
})();
