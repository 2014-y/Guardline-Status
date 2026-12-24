// Claude 桌面 App 多账号：每个账号保存一整套 %APPDATA%\Claude 数据目录。
// 切换 = 关闭桌面 App -> 当前目录改名存档 -> 目标存档改名为 %APPDATA%\Claude -> 重新打开。
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace ClaudeSwitcher
{
    class DesktopProfile
    {
        public string Id;
        public string Remark;
        public string Dir;
        public bool Active;
        public DateTime LastUsed;
        public string Email;
        public int Sessions;
        public bool LoggedIn;
        public bool DesktopLoggedIn;
        public bool WebLoggedIn;
        public string PreferredMode;
        public bool HasOAuth;   // 付费订阅账号才会在 config.json 里生成 oauth 令牌缓存；免费账号登录后没有
    }

    static class DesktopStore
    {
        static readonly UTF8Encoding Utf8 = new UTF8Encoding(false);
        const string Marker = ".cs-profile";

        static string Env(string name, Environment.SpecialFolder fallback)
        {
            var v = Environment.GetEnvironmentVariable(name);
            return string.IsNullOrEmpty(v) ? Environment.GetFolderPath(fallback) : v;
        }

        public static readonly string LocalAppData = Env("CLAUDE_SWITCHER_LOCALAPPDATA", Environment.SpecialFolder.LocalApplicationData);

        // ---------- 两种安装方式 ----------
        // 传统安装版（Squirrel）：程序在 %LOCALAPPDATA%\AnthropicClaude，数据在 %APPDATA%\Claude
        // MSIX 包版（官网新安装包 / 微软商店 / winget）：程序在 C:\Program Files\WindowsApps\Claude_*，
        //   数据被系统重定向到 %LOCALAPPDATA%\Packages\Claude_<发布者>\LocalCache\Roaming\Claude
        public static readonly string MsixPackageDir = FindMsixPackageDir();
        public static readonly string AppData = ResolveAppData();
        // 数据是否放在 MSIX 的重定向文件夹里（仅用于显示）
        public static bool DataInPackage { get { return MsixPackageDir != null && AppData.StartsWith(MsixPackageDir + "\\", StringComparison.OrdinalIgnoreCase); } }

        static string FindMsixPackageDir()
        {
            try
            {
                var root = Path.Combine(LocalAppData, "Packages");
                if (!Directory.Exists(root)) return null;
                // 包目录名就是「包系列名」，例如 Claude_pzs8sxrjxfjjc；取最近有数据活动的那个
                return Directory.GetDirectories(root, "Claude_*")
                    .Where(d => Directory.Exists(Path.Combine(d, @"LocalCache\Roaming\Claude")) || Directory.Exists(Path.Combine(d, "LocalCache")))
                    .OrderByDescending(d => Stamp(Path.Combine(d, @"LocalCache\Roaming\Claude")))
                    .FirstOrDefault();
            }
            catch { return null; }
        }

        // 数据目录最近一次活动的时间（登录信息 / 配置文件的修改时间）
        static DateTime Stamp(string claudeDir)
        {
            var t = DateTime.MinValue;
            foreach (var f in new[] { "config.json", "Local State", @"Local Storage\leveldb" })
            {
                try
                {
                    var p = Path.Combine(claudeDir, f);
                    var w = File.Exists(p) ? File.GetLastWriteTimeUtc(p) : Directory.Exists(p) ? Directory.GetLastWriteTimeUtc(p) : DateTime.MinValue;
                    if (w > t) t = w;
                }
                catch { }
            }
            return t;
        }

        // MSIX 版到底用哪个文件夹，取决于这台电脑的历史：
        //   以前装过旧版 Claude（真实的 %APPDATA%\Claude 已存在）→ MSIX 版继续用这个真实文件夹；
        //   全新安装 → 用系统重定向的 Packages\Claude_*\LocalCache\Roaming\Claude。
        // 所以不能看「装没装传统版」，而要看哪个文件夹里真的有登录、由本工具管理、最近被使用。
        static bool HasLogin(string claudeDir)
        {
            try { var c = Path.Combine(claudeDir, "config.json"); return File.Exists(c) && File.ReadAllText(c).Contains("\"oauth:tokenCache"); } catch { return false; }
        }
        static int Score(string claudeDir)
        {
            if (!Directory.Exists(claudeDir)) return -1;
            return (HasLogin(claudeDir) ? 4 : 0) + (File.Exists(Path.Combine(claudeDir, Marker)) ? 2 : 0);
        }
        static string ResolveAppData()
        {
            var forced = Environment.GetEnvironmentVariable("CLAUDE_SWITCHER_APPDATA");
            if (!string.IsNullOrEmpty(forced)) return forced;
            var roaming = Env("CLAUDE_SWITCHER_ROAMING", Environment.SpecialFolder.ApplicationData);
            if (MsixPackageDir == null) return roaming;
            var msixRoaming = Path.Combine(MsixPackageDir, @"LocalCache\Roaming");
            string real = Path.Combine(roaming, "Claude"), virt = Path.Combine(msixRoaming, "Claude");
            int rs = Score(real), vs = Score(virt);
            if (rs < 0 && vs < 0) return ClassicInstalled ? roaming : msixRoaming; // 都还没有数据：按安装方式
            if (rs != vs) return rs > vs ? roaming : msixRoaming;                     // 有登录 > 有本工具标记 > 只是存在
            return Stamp(virt) > Stamp(real) ? msixRoaming : roaming;                // 不分上下时看谁最近被使用
        }
        // 传统安装版的程序文件（没有就是 null）。只认真正的 claude.exe：
        // 从旧版升级到 MSIX 版的电脑上，AnthropicClaude 文件夹常常还留着（只剩日志 / Update.exe），
        // 以前光看文件夹在不在，就把这种电脑当成传统版，切换后去那里找 claude.exe 启动而失败。
        static string ClassicExe()
        {
            try
            {
                var dir = Path.Combine(LocalAppData, "AnthropicClaude");
                var stub = Path.Combine(dir, "claude.exe");
                if (File.Exists(stub)) return stub;
                if (Directory.Exists(dir))
                {
                    var appExe = Directory.GetDirectories(dir, "app-*")
                        .OrderByDescending(d => d, StringComparer.OrdinalIgnoreCase)
                        .Select(d => Path.Combine(d, "claude.exe")).FirstOrDefault(File.Exists);
                    if (appExe != null) return appExe;
                }
                foreach (var cand in new[] {
                    Path.Combine(LocalAppData, @"Programs\Claude\Claude.exe"),
                    Path.Combine(LocalAppData, @"Programs\AnthropicClaude\claude.exe"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Claude\Claude.exe")
                })
                {
                    if (File.Exists(cand)) return cand;
                }
                return null;
            }
            catch { return null; }
        }
        static bool ClassicInstalled { get { return ClassicExe() != null; } }
        // 最近一次看到桌面 App 在运行时，它是哪种安装方式（true = MSIX 包版）；没看到过为 null
        static bool? seenMsix;
        // 从运行中的进程路径得到的包系列名（...\WindowsApps\Claude_1.2.3.0_x64__pzs8sxrjxfjjc\... → Claude_pzs8sxrjxfjjc）
        static string seenFamily;
        static readonly Regex MsixPathRe = new Regex(@"\\WindowsApps\\(Claude)_[^\\_]+_[^\\_]*_[^\\_]*_([^\\]+)\\", RegexOptions.IgnoreCase);
        static void NoteRunning(IEnumerable<string> paths)
        {
            foreach (var p in paths)
            {
                if (string.IsNullOrEmpty(p)) continue;
                var m = MsixPathRe.Match(p);
                if (m.Success) { seenMsix = true; seenFamily = m.Groups[1].Value + "_" + m.Groups[2].Value; return; }
                if (p.IndexOf("\\WindowsApps\\Claude_", StringComparison.OrdinalIgnoreCase) >= 0) { seenMsix = true; return; }
                if (p.StartsWith(Path.Combine(LocalAppData, "AnthropicClaude") + "\\", StringComparison.OrdinalIgnoreCase)) { seenMsix = false; return; }
            }
        }
        // 启动 / 识别桌面 App 用哪种方式：先看它实际是从哪里运行的；没运行过就看装了什么（有真正的传统版程序才算传统版）
        public static bool MsixApp
        {
            get
            {
                if (seenMsix.HasValue) return seenMsix.Value;
                return ClassicExe() == null && (MsixPackageDir != null || seenFamily != null);
            }
        }
        public static string Edition { get { return MsixApp ? "MSIX 包版" : "传统安装版"; } }
        public static readonly string ActiveDir = Path.Combine(AppData, "Claude");
        public static readonly string ProfilesDir = Path.Combine(AppData, "Claude-profiles");
        static bool TestMode { get { return Environment.GetEnvironmentVariable("CLAUDE_SWITCHER_TEST") == "1"; } }

        // ---------- 标记文件：第一行 id，第二行备注，第三行可选首选载体（web / desktop） ----------
        static string[] ReadMarker(string dir)
        {
            var p = Path.Combine(dir, Marker);
            if (!File.Exists(p)) return null;
            var lines = File.ReadAllLines(p, Utf8);
            if (lines.Length == 0 || lines[0].Trim().Length == 0) return null;
            return new[] {
                lines[0].Trim(),
                lines.Length > 1 && lines[1].Trim().Length > 0 ? lines[1].Trim() : lines[0].Trim(),
                lines.Length > 2 ? lines[2].Trim() : ""
            };
        }

        static void WriteMarker(string dir, string id, string remark, string preferredMode = null)
        {
            if (preferredMode == null)
            {
                var prev = ReadMarker(dir);
                preferredMode = (prev != null && prev.Length > 2) ? prev[2] : "";
            }
            if (!string.IsNullOrEmpty(preferredMode))
                File.WriteAllLines(Path.Combine(dir, Marker), new[] { id, remark, preferredMode }, Utf8);
            else
                File.WriteAllLines(Path.Combine(dir, Marker), new[] { id, remark }, Utf8);
        }

        static string NewId(string exclude)
        {
            int n = 1;
            while (true)
            {
                var id = "p" + n;
                if (id != exclude && !Directory.Exists(Path.Combine(ProfilesDir, id))) return id;
                n++;
            }
        }

        // 当前目录没有标记时，仅当存在真实登录痕迹或邮箱信息时才自动登记为一个账号（避免删除唯一账号清空凭证后又自动冒出空壳“账号 1”）
        public static string[] EnsureActiveMarker()
        {
            if (!Directory.Exists(ActiveDir)) return null;
            var m = ReadMarker(ActiveDir);
            if (m != null) return m;
            string cfgTxt = "";
            try
            {
                var cfgPath = Path.Combine(ActiveDir, "config.json");
                if (File.Exists(cfgPath)) cfgTxt = File.ReadAllText(cfgPath, Encoding.UTF8);
            }
            catch { }
            var email = DetectEmail(ActiveDir);
            bool hasAuth = cfgTxt.Contains("\"oauth:tokenCache") || WebSignedIn(ActiveDir, cfgTxt) || email.Length > 0;
            if (!hasAuth) return null;
            var id = NewId(null);
            WriteMarker(ActiveDir, id, email.Length > 0 ? email : "账号 1");
            return ReadMarker(ActiveDir);
        }

        public static List<DesktopProfile> Load()
        {
            var list = new List<DesktopProfile>();
            var am = EnsureActiveMarker();
            if (am != null) list.Add(Make(ActiveDir, am, true));
            if (Directory.Exists(ProfilesDir))
            {
                foreach (var d in Directory.GetDirectories(ProfilesDir))
                {
                    var m = ReadMarker(d);
                    if (m == null) continue;
                    if (am != null && m[0] == am[0]) continue;
                    list.Add(Make(d, m, false));
                }
            }
            return list.OrderByDescending(p => p.Active).ThenByDescending(p => p.LastUsed).ToList();
        }

        static DesktopProfile Make(string dir, string[] m, bool active)
        {
            var p = new DesktopProfile { Id = m[0], Remark = m[1], Dir = dir, Active = active, PreferredMode = m.Length > 2 ? m[2] : "" };
            try { p.LastUsed = File.GetLastWriteTime(Path.Combine(dir, Marker)); } catch { }
            p.Email = DetectEmail(dir);
            // 登录信息：
            //   1) config.json 里有 oauth 令牌缓存 → 桌面客户端已登录（付费订阅账号）
            //   2) 免费账号桌面登录后没有 oauth 令牌，改看客户端登录标记 + claude.ai 登录 Cookie
            //   3) 独立浏览器内核网页模式登录：检测 web-kernels/<id>_* 下的 claude.ai sessionKey Cookie 与存储邮箱
            try
            {
                var cfg = Path.Combine(dir, "config.json");
                var txt = File.Exists(cfg) ? File.ReadAllText(cfg) : "";
                p.HasOAuth = txt.Contains("\"oauth:tokenCache");
                p.DesktopLoggedIn = p.HasOAuth || WebSignedIn(dir, txt);
            }
            catch { }
            try
            {
                bool wLogin; string wEmail;
                InspectWebKernelProfiles(p.Id, out wLogin, out wEmail);
                p.WebLoggedIn = wLogin;
                if (string.IsNullOrEmpty(p.Email) && !string.IsNullOrEmpty(wEmail)) p.Email = wEmail;
            }
            catch { }
            p.LoggedIn = p.DesktopLoggedIn || p.WebLoggedIn;
            try
            {
                var s = Path.Combine(dir, "claude-code-sessions");
                if (Directory.Exists(s))
                    p.Sessions = Directory.GetFiles(s, "*", SearchOption.AllDirectories).Count(f => !Path.GetFileName(f).StartsWith("deleted_"));
            }
            catch { }
            return p;
        }

        static bool FileContainsSessionKey(string cookieFile)
        {
            if (!File.Exists(cookieFile)) return false;
            try
            {
                using (var fs = new FileStream(cookieFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (fs.Length <= 0 || fs.Length > 48L * 1024 * 1024) return false;
                    var buf = new byte[fs.Length];
                    int n = 0;
                    while (n < buf.Length) { int r = fs.Read(buf, n, buf.Length - n); if (r <= 0) break; n += r; }
                    return ContainsBytes(buf, n, SessionKeyBytes);
                }
            }
            catch { return false; }
        }

        static string DetectWebProfileEmail(string webProfDir)
        {
            try
            {
                var roots = new[] {
                    Path.Combine(webProfDir, @"storage\default\https+++claude.ai"),
                    Path.Combine(webProfDir, @"Default\IndexedDB\https_claude.ai_0.indexeddb.blob"),
                    Path.Combine(webProfDir, @"Default\IndexedDB\https_claude.ai_0.indexeddb.leveldb"),
                    Path.Combine(webProfDir, @"Default\Local Storage\leveldb"),
                    Path.Combine(webProfDir, @"IndexedDB\https_claude.ai_0.indexeddb.leveldb"),
                    Path.Combine(webProfDir, @"Local Storage\leveldb")
                };
                var files = new List<FileInfo>();
                foreach (var r in roots)
                    if (Directory.Exists(r))
                        files.AddRange(new DirectoryInfo(r).GetFiles("*", SearchOption.AllDirectories).Where(f => f.Length > 0 && f.Length < 8 * 1024 * 1024));
                if (files.Count == 0) return "";
                var stamp = files.Max(f => f.LastWriteTimeUtc);
                Tuple<DateTime, string> c;
                if (EmailCache.TryGetValue(webProfDir, out c) && c.Item1 == stamp) return c.Item2;

                var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                foreach (var f in files)
                {
                    byte[] b;
                    try
                    {
                        using (var fs = new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                        {
                            b = new byte[fs.Length];
                            int read = 0;
                            while (read < b.Length) { int k = fs.Read(b, read, b.Length - read); if (k <= 0) break; read += k; }
                        }
                    }
                    catch { continue; }
                    foreach (var text in new[] { Encoding.UTF8.GetString(b), Encoding.Unicode.GetString(b) })
                    {
                        foreach (Match qm in QuotedEmailRe.Matches(text))
                        {
                            var qe = SanitizeEmailCandidate(qm.Groups[1].Value);
                            if (string.IsNullOrEmpty(qe)) continue;
                            int n; counts.TryGetValue(qe, out n); counts[qe] = n + 10;
                        }
                        foreach (Match m in EmailRe.Matches(text))
                        {
                            var e = SanitizeEmailCandidate(m.Value);
                            if (string.IsNullOrEmpty(e)) continue;
                            int n; counts.TryGetValue(e, out n); counts[e] = n + 1;
                        }
                    }
                }
                var best = counts.OrderByDescending(kv => kv.Value).Select(kv => kv.Key).FirstOrDefault() ?? "";
                EmailCache[webProfDir] = Tuple.Create(stamp, best);
                return best;
            }
            catch { return ""; }
        }

        static void InspectWebKernelProfiles(string accountId, out bool loggedIn, out string email)
        {
            loggedIn = false;
            email = "";
            if (string.IsNullOrEmpty(accountId)) return;
            var root = Path.Combine(ProfilesDir, "web-kernels");
            if (!Directory.Exists(root)) return;
            var prefix = Regex.Replace(accountId + "_", @"[^A-Za-z0-9_\-]", "_");
            var dirs = Directory.GetDirectories(root)
                .Where(d => Path.GetFileName(d).StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(d => Directory.GetLastWriteTimeUtc(d))
                .ToList();
            foreach (var d in dirs)
            {
                if (!loggedIn)
                {
                    foreach (var rel in new[] { "cookies.sqlite", "cookies.sqlite-wal", @"Default\Network\Cookies", @"Default\Cookies", @"Network\Cookies", "Cookies" })
                    {
                        if (FileContainsSessionKey(Path.Combine(d, rel))) { loggedIn = true; break; }
                    }
                }
                if (string.IsNullOrEmpty(email))
                {
                    var em = DetectWebProfileEmail(d);
                    if (!string.IsNullOrEmpty(em)) email = em;
                }
                if (loggedIn && !string.IsNullOrEmpty(email)) break;
            }
        }

        public static bool ShouldOpenInWebKernel(DesktopProfile p)
        {
            if (!IsDesktopInstalled) return true;
            if (p != null)
            {
                if (string.Equals(p.PreferredMode, "web", StringComparison.OrdinalIgnoreCase)) return true;
                if (string.Equals(p.PreferredMode, "desktop", StringComparison.OrdinalIgnoreCase)) return false;
                if (p.WebLoggedIn && !p.DesktopLoggedIn) return true;
                if (p.DesktopLoggedIn && !p.WebLoggedIn) return false;
            }
            return Settings.Bool("preferWebKernelOpen");
        }

        public static void LaunchPreferred(string id = null, string customUrl = null)
        {
            var list = Load();
            var target = !string.IsNullOrEmpty(id) ? list.FirstOrDefault(x => x.Id == id) : list.FirstOrDefault(x => x.Active);
            var url = !string.IsNullOrEmpty(customUrl) ? customUrl : ((target == null || !target.LoggedIn) ? "https://claude.ai/login" : "https://claude.ai/new");
            if (ShouldOpenInWebKernel(target))
            {
                var webUrl = !string.IsNullOrEmpty(customUrl) ? customUrl : ((target == null || !target.WebLoggedIn) ? "https://claude.ai/login" : "https://claude.ai/new");
                LaunchWebInSelectedKernel(webUrl, target != null ? target.Id : "default");
            }
            else
            {
                LaunchDesktop(url);
            }
        }

        // 免费账号的登录判断：客户端在 config.json 里记录了「当前窗口为已登录状态」且有账号 UUID，
        // 再用 claude.ai 的 sessionKey 登录 Cookie 复核；Cookie 库正被客户端占用读不到时，以客户端记录为准。
        static readonly Regex SignedFlagRe = new Regex("\"windowSizeWasSignedIn\"\\s*:\\s*true");
        static readonly Regex AcctUuidRe = new Regex("\"lastKnownAccountUuid\"\\s*:\\s*\"[0-9a-fA-F-]{8,}\"");
        static readonly byte[] SessionKeyBytes = Encoding.ASCII.GetBytes("sessionKey");
        static bool WebSignedIn(string dir, string cfgText)
        {
            if (string.IsNullOrEmpty(cfgText) || !SignedFlagRe.IsMatch(cfgText) || !AcctUuidRe.IsMatch(cfgText)) return false;
            foreach (var rel in new[] { @"Network\Cookies", "Cookies" })
            {
                var f = Path.Combine(dir, rel);
                if (!File.Exists(f)) continue;
                try
                {
                    using (var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        if (fs.Length > 64L * 1024 * 1024) return true;
                        var buf = new byte[fs.Length];
                        int n = 0;
                        while (n < buf.Length) { int r = fs.Read(buf, n, buf.Length - n); if (r <= 0) break; n += r; }
                        return ContainsBytes(buf, n, SessionKeyBytes);
                    }
                }
                catch { return true; }   // 客户端运行中独占 Cookie 库：以客户端自身的登录记录为准
            }
            return true;
        }
        static bool ContainsBytes(byte[] hay, int len, byte[] needle)
        {
            for (int i = 0; i + needle.Length <= len; i++)
            {
                if (hay[i] != needle[0]) continue;
                int j = 1;
                while (j < needle.Length && hay[i + j] == needle[j]) j++;
                if (j == needle.Length) return true;
            }
            return false;
        }

        // ---------- 从 claude.ai 的配置与 IndexedDB 里识别登录邮箱（识别不到就为空） ----------
        static readonly Dictionary<string, Tuple<DateTime, string>> EmailCache = new Dictionary<string, Tuple<DateTime, string>>();
        static readonly Regex EmailRe = new Regex(@"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,100}\.[A-Za-z]{2,12}");
        static readonly Regex QuotedEmailRe = new Regex(@"[""':<\s\0]([A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,100}\.[A-Za-z]{2,10})(?=[""'>,\s\0;])");
        static readonly HashSet<string> KnownTlds = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "com","net","org","edu","gov","mil","int","io","ai","co","me","cc","tv","app","dev","xyz","top","vip","pro","icu","info","biz","name","mobi","live","online","site","tech","cloud","club","team","work","email","protonmail",
            "cn","jp","kr","tw","hk","mo","sg","my","id","th","vn","ph","in","uk","de","fr","it","es","nl","ch","at","be","se","no","dk","fi","pl","cz","ru","ua","tr","il","ae","au","nz","ca","us","mx","br","ar","cl","za"
        };
        static readonly string[] TrimBaseTlds = new[] { "com", "net", "org", "edu", "gov", "io", "ai", "co", "me", "cn", "jp", "kr", "tw", "hk", "sg", "uk", "de", "fr", "ru", "au", "ca", "us" };

        public static string SanitizeEmailCandidate(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "";
            var e = raw.Trim().ToLowerInvariant();
            int at = e.IndexOf('@');
            if (at <= 0 || at != e.LastIndexOf('@')) return "";
            var dom = e.Substring(at + 1);
            int dot = dom.LastIndexOf('.');
            if (dot <= 0 || dot >= dom.Length - 1) return "";
            var tld = dom.Substring(dot + 1);
            if (!KnownTlds.Contains(tld))
            {
                string fixedTld = null;
                foreach (var bt in TrimBaseTlds)
                {
                    if (tld.Length > bt.Length && tld.StartsWith(bt, StringComparison.Ordinal))
                    {
                        fixedTld = bt;
                        break;
                    }
                }
                if (fixedTld == null) return "";
                dom = dom.Substring(0, dot + 1) + fixedTld;
                e = e.Substring(0, at + 1) + dom;
            }
            if (dom == "anthropic.com" || dom.EndsWith(".anthropic.com") || dom == "claude.ai" || dom.EndsWith(".claude.ai")
                || e.Contains("example.") || e.Contains("sentry") || e.Contains("statsig") || e.Contains("intercom")
                || e.Contains("segment.") || dom.EndsWith(".png") || dom.EndsWith(".svg") || dom.EndsWith(".js") || dom.EndsWith(".css"))
                return "";
            return e;
        }

        public static string DetectEmail(string dir)
        {
            try
            {
                var cfgPath = Path.Combine(dir, "config.json");
                if (File.Exists(cfgPath))
                {
                    try
                    {
                        var cfgTxt = File.ReadAllText(cfgPath, Encoding.UTF8);
                        foreach (Match qm in QuotedEmailRe.Matches(" " + cfgTxt + " "))
                        {
                            var ce = SanitizeEmailCandidate(qm.Groups[1].Value);
                            if (!string.IsNullOrEmpty(ce)) return ce;
                        }
                    }
                    catch { }
                }
                var roots = new[] {
                    Path.Combine(dir, @"IndexedDB\https_claude.ai_0.indexeddb.blob"),
                    Path.Combine(dir, @"IndexedDB\https_claude.ai_0.indexeddb.leveldb"),
                    Path.Combine(dir, @"Local Storage\leveldb")
                };
                var files = new List<FileInfo>();
                foreach (var r in roots)
                    if (Directory.Exists(r))
                        files.AddRange(new DirectoryInfo(r).GetFiles("*", SearchOption.AllDirectories).Where(f => f.Length < 8 * 1024 * 1024));
                if (files.Count == 0) return "";
                var stamp = files.Max(f => f.LastWriteTimeUtc);
                Tuple<DateTime, string> c;
                if (EmailCache.TryGetValue(dir, out c) && c.Item1 == stamp) return c.Item2;

                var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                foreach (var f in files)
                {
                    byte[] b;
                    try
                    {
                        using (var fs = new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                        {
                            b = new byte[fs.Length];
                            int read = 0;
                            while (read < b.Length) { int k = fs.Read(b, read, b.Length - read); if (k <= 0) break; read += k; }
                        }
                    }
                    catch { continue; }
                    foreach (var text in new[] { Encoding.UTF8.GetString(b), Encoding.Unicode.GetString(b) })
                    {
                        foreach (Match qm in QuotedEmailRe.Matches(text))
                        {
                            var qe = SanitizeEmailCandidate(qm.Groups[1].Value);
                            if (string.IsNullOrEmpty(qe)) continue;
                            int n; counts.TryGetValue(qe, out n); counts[qe] = n + 10;
                        }
                        foreach (Match m in EmailRe.Matches(text))
                        {
                            var e = SanitizeEmailCandidate(m.Value);
                            if (string.IsNullOrEmpty(e)) continue;
                            int n; counts.TryGetValue(e, out n); counts[e] = n + 1;
                        }
                    }
                }
                var best = counts.OrderByDescending(kv => kv.Value).Select(kv => kv.Key).FirstOrDefault() ?? "";
                EmailCache[dir] = Tuple.Create(stamp, best);
                return best;
            }
            catch { return ""; }
        }

        // ---------- 诊断信息：别人的电脑上用不了时，导出这份报告就能看出卡在哪一步 ----------
        // 只写路径、有没有、时间和数量；不含令牌、Cookie、会话内容，邮箱和用户名打码。
        static string MaskText(string s)
        {
            if (string.IsNullOrEmpty(s)) return s ?? "";
            s = EmailRe.Replace(s, m => { var v = m.Value; int at = v.IndexOf('@'); return (at > 2 ? v.Substring(0, 2) : v.Substring(0, 1)) + "***" + v.Substring(at); });
            var user = Environment.UserName;
            if (!string.IsNullOrEmpty(user) && user.Length > 1) s = Regex.Replace(s, @"(?i)\\Users\\" + Regex.Escape(user) + @"(?=\\|$)", @"\Users\<用户>");
            return s;
        }
        static string DirInfo(string dir)
        {
            if (!Directory.Exists(dir)) return "不存在";
            var st = Stamp(dir);
            return "存在，" + (HasLogin(dir) ? "有登录" : "没有登录") + (File.Exists(Path.Combine(dir, Marker)) ? "，有本工具标记" : "，没有本工具标记")
                + "，最近活动 " + (st == DateTime.MinValue ? "无" : st.ToLocalTime().ToString("MM-dd HH:mm"));
        }
        public static string Diagnose()
        {
            var sb = new StringBuilder();
            Action<string, Func<string>> line = (k, f) => { string v; try { v = f(); } catch (Exception ex) { v = "读取出错：" + ex.Message; } sb.AppendLine(k + "：" + MaskText(v)); };
            sb.AppendLine("账号中心诊断信息  " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            sb.AppendLine("（不含登录令牌、Cookie 和会话内容；邮箱和用户名已打码）");
            sb.AppendLine();
            sb.AppendLine("== 系统 ==");
            line("工具版本", () => File.GetLastWriteTime(System.Windows.Forms.Application.ExecutablePath).ToString("yyyy-MM-dd HH:mm") + " 编译，位置 " + System.Windows.Forms.Application.ExecutablePath);
            line("Windows", () => Environment.OSVersion.VersionString + (Environment.Is64BitOperatingSystem ? " 64 位" : " 32 位"));
            line(".NET Framework", () => Convert.ToString(Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full", "Release", "未知")) + "（528040 以上是 4.8）");
            line("管理员权限", () => new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator) ? "是" : "否");
            line("界面组件", () => WebUi.Available ? "WebView2 可用" : "WebView2 不可用（改用 Edge 窗口）");
            sb.AppendLine();
            sb.AppendLine("== 桌面客户端安装状态 ==");
            var classicDir = Path.Combine(LocalAppData, "AnthropicClaude");
            line("传统安装版程序", () => ClassicExe() ?? "没有");
            line("客户端安装目录", () => !Directory.Exists(classicDir) ? "不存在"
                : "存在，里面有：" + string.Join("、", Directory.GetFileSystemEntries(classicDir).Select(Path.GetFileName).Take(12)));
            line("MSIX 包文件夹", () =>
            {
                var root = Path.Combine(LocalAppData, "Packages");
                var ds = Directory.Exists(root) ? Directory.GetDirectories(root).Where(d => Path.GetFileName(d).IndexOf("claude", StringComparison.OrdinalIgnoreCase) >= 0 || Path.GetFileName(d).IndexOf("anthropic", StringComparison.OrdinalIgnoreCase) >= 0).ToList() : new List<string>();
                if (ds.Count == 0) return "没有找到";
                return string.Join("；", ds.Select(d => Path.GetFileName(d) + "（LocalCache " + (Directory.Exists(Path.Combine(d, "LocalCache")) ? "有" : "无")
                    + "，Roaming 子目录 " + (Directory.Exists(Path.Combine(d, @"LocalCache\Roaming\Claude")) ? "有" : "无") + "）"));
            });
            line("工具认定的 MSIX 包", () => MsixPackageDir ?? "无");
            line("正在运行的客户端进程", () =>
            {
                var ps = Process.GetProcessesByName("claude").Select(p => ProcessPath(p) ?? "（读不到路径）").Distinct().ToList();
                return ps.Count == 0 ? "没有在运行" : string.Join("；", ps.Take(6));
            });
            line("工具认出的桌面客户端进程数", () => DesktopProcesses().Count.ToString());
            line("按哪种方式启动", () => Edition + (seenMsix.HasValue ? "（按运行中的进程判断）" : "（按安装情况判断）"));
            line("MSIX 应用 ID", () => MsixApp ? MsixAppId() : "不适用");
            sb.AppendLine();
            sb.AppendLine("== 数据文件夹 ==");
            var roaming = Env("CLAUDE_SWITCHER_ROAMING", Environment.SpecialFolder.ApplicationData);
            line("传统数据目录", () => DirInfo(Path.Combine(roaming, "Claude")));
            line("MSIX 重定向文件夹", () => MsixPackageDir == null ? "不适用" : DirInfo(Path.Combine(MsixPackageDir, @"LocalCache\Roaming\Claude")));
            line("工具正在用的数据文件夹", () => ActiveDir + "（" + DirInfo(ActiveDir) + "）");
            line("存档文件夹", () => ProfilesDir + (Directory.Exists(ProfilesDir) ? "，存档 " + Directory.GetDirectories(ProfilesDir).Length + " 个" : "，还不存在"));
            line("数据文件夹里的内容", () => !Directory.Exists(ActiveDir) ? "不存在" : string.Join("、", Directory.GetFileSystemEntries(ActiveDir).Select(Path.GetFileName).Take(40)));
            line("config.json 里的项目名", () =>
            {
                var c = Path.Combine(ActiveDir, "config.json");
                if (!File.Exists(c)) return "没有 config.json";
                var keys = Regex.Matches(File.ReadAllText(c), "\"([A-Za-z][A-Za-z0-9:_\\-]{2,40})\"\\s*:").Cast<Match>().Select(m => m.Groups[1].Value).Distinct().Take(40);
                return string.Join("、", keys);
            });
            sb.AppendLine();
            sb.AppendLine("== 账号 ==");
            try
            {
                var list = Load();
                sb.AppendLine("共 " + list.Count + " 个");
                int i = 0;
                foreach (var p in list)
                {
                    var q = QuotaReader.Read(p.Dir);
                    sb.AppendLine("  " + (++i) + ". " + (p.Active ? "[当前] " : "") + (p.LoggedIn ? "已登录" : "未登录") + "，邮箱" + (p.Email.Length > 0 ? "识别到" : "没识别到")
                        + "，会话文件 " + p.Sessions + " 个，额度记录" + (q != null ? "有" : "没有") + "，文件夹 " + MaskText(p.Dir));
                }
            }
            catch (Exception ex) { sb.AppendLine("读取账号出错：" + MaskText(ex.ToString())); }
            sb.AppendLine();
            sb.AppendLine("== 最近的操作日志（最多 40 条）==");
            try
            {
                var json = new System.Web.Script.Serialization.JavaScriptSerializer { MaxJsonLength = int.MaxValue };
                foreach (var o in OpLog.Read(40)) sb.AppendLine("  " + MaskText(json.Serialize(o)));
            }
            catch (Exception ex) { sb.AppendLine("读取日志出错：" + ex.Message); }
            return sb.ToString();
        }

        // ---------- 进程控制 ----------
        static string InstallDir { get { return Path.Combine(LocalAppData, "AnthropicClaude"); } }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(int access, bool inherit, int pid);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
        static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder name, ref int size);
        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr h);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern bool SetForegroundWindow(IntPtr hWnd);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern bool IsIconic(IntPtr hWnd);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern bool AllowSetForegroundWindow(int dwProcessId);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern IntPtr GetForegroundWindow();
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        static extern uint GetCurrentThreadId();
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern bool BringWindowToTop(IntPtr hWnd);

        public static bool IsDesktopInstalled
        {
            get { return ClassicExe() != null || MsixPackageDir != null || seenFamily != null; }
        }

        static void BringHwndToFront(IntPtr hwnd)
        {
            if (hwnd == IntPtr.Zero) return;
            uint fgTid = 0, curTid = 0;
            bool attached = false;
            try
            {
                AllowSetForegroundWindow(-1);
                IntPtr fg = GetForegroundWindow();
                if (fg != IntPtr.Zero && fg != hwnd)
                {
                    uint dummyPid;
                    fgTid = GetWindowThreadProcessId(fg, out dummyPid);
                    curTid = GetCurrentThreadId();
                    if (fgTid != 0 && curTid != 0 && fgTid != curTid)
                        attached = AttachThreadInput(curTid, fgTid, true);
                }
                keybd_event(0x12, 0, 0, UIntPtr.Zero);
                keybd_event(0x12, 0, 2, UIntPtr.Zero);
                ShowWindow(hwnd, IsIconic(hwnd) ? 9 : 5);
                SetWindowPos(hwnd, new IntPtr(-1), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0040); // HWND_TOPMOST | SWP_SHOWWINDOW
                SetWindowPos(hwnd, new IntPtr(-2), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0040); // HWND_NOTOPMOST | SWP_SHOWWINDOW
                BringWindowToTop(hwnd);
                SetForegroundWindow(hwnd);
            }
            catch { }
            finally
            {
                if (attached) try { AttachThreadInput(curTid, fgTid, false); } catch { }
            }
        }

        static void WatchAndFocusDesktopAsync()
        {
            if (TestMode) return;
            new Thread(() =>
            {
                for (int i = 0; i < 80; i++)
                {
                    Thread.Sleep(150);
                    try
                    {
                        foreach (var rp in DesktopProcesses())
                        {
                            rp.Refresh();
                            if (rp.MainWindowHandle != IntPtr.Zero)
                            {
                                BringHwndToFront(rp.MainWindowHandle);
                                return;
                            }
                        }
                    }
                    catch { }
                }
            }) { IsBackground = true }.Start();
        }

        static void WatchAndFocusPidAsync(int pid, string exeLeaf)
        {
            if (TestMode) return;
            new Thread(() =>
            {
                var stem = Path.GetFileNameWithoutExtension(exeLeaf ?? "");
                for (int i = 0; i < 80; i++)
                {
                    Thread.Sleep(150);
                    try
                    {
                        if (pid > 0)
                        {
                            try
                            {
                                var pr = Process.GetProcessById(pid);
                                if (pr.MainWindowHandle != IntPtr.Zero) { BringHwndToFront(pr.MainWindowHandle); return; }
                            }
                            catch { }
                        }
                        if (!string.IsNullOrEmpty(stem))
                        {
                            foreach (var cand in Process.GetProcessesByName(stem))
                            {
                                if (cand.MainWindowHandle != IntPtr.Zero)
                                {
                                    BringHwndToFront(cand.MainWindowHandle);
                                    return;
                                }
                            }
                        }
                    }
                    catch { }
                }
            }) { IsBackground = true }.Start();
        }

        public static Dictionary<string, object> GetSelectedBrowserKernel()
        {
            var roaming = Env("CLAUDE_SWITCHER_ROAMING", Environment.SpecialFolder.ApplicationData);
            var jsonPath = Path.Combine(roaming, @"RouterPanel\isolation\browser_engine.json");
            string kid = "fp_chromium", name = "Fingerprint-Chromium（指纹隔离内核）", shortName = "指纹 Chromium", family = "chromium", exePath = "";
            string chrExt = Path.Combine(roaming, @"RouterPanel\isolation\extensions\Claude-区域环境插件");
            string gkExt = Path.Combine(roaming, @"RouterPanel\isolation\extensions\Claude-区域环境插件-Gecko");
            string lang = "en-US", tz = "";
            try
            {
                if (File.Exists(jsonPath))
                {
                    var ser = new System.Web.Script.Serialization.JavaScriptSerializer { MaxJsonLength = 1048576 };
                    var d = ser.Deserialize<Dictionary<string, object>>(File.ReadAllText(jsonPath, Encoding.UTF8));
                    if (d != null)
                    {
                        if (d.ContainsKey("kernel_id") && d["kernel_id"] != null) kid = Convert.ToString(d["kernel_id"]);
                        if (d.ContainsKey("name") && d["name"] != null) name = Convert.ToString(d["name"]);
                        if (d.ContainsKey("short_name") && d["short_name"] != null) shortName = Convert.ToString(d["short_name"]);
                        if (d.ContainsKey("family") && d["family"] != null) family = Convert.ToString(d["family"]);
                        if (d.ContainsKey("exe_path") && d["exe_path"] != null) exePath = Convert.ToString(d["exe_path"]);
                        if (d.ContainsKey("chromium_ext_dir") && d["chromium_ext_dir"] != null) chrExt = Convert.ToString(d["chromium_ext_dir"]);
                        if (d.ContainsKey("gecko_ext_dir") && d["gecko_ext_dir"] != null) gkExt = Convert.ToString(d["gecko_ext_dir"]);
                        if (d.ContainsKey("language") && d["language"] != null) lang = Convert.ToString(d["language"]);
                        if (d.ContainsKey("timezone") && d["timezone"] != null) tz = Convert.ToString(d["timezone"]);
                    }
                }
            }
            catch { }

            if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath))
            {
                var hostDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
                var parentDir = Directory.GetParent(hostDir) != null ? Directory.GetParent(hostDir).FullName : hostDir;
                var cands = family == "gecko" || kid == "firefox"
                    ? new[] {
                        Path.Combine(parentDir, @"engines\firefox\firefox.exe"),
                        Path.Combine(hostDir, @"engines\firefox\firefox.exe"),
                        Path.Combine(LocalAppData, @"Programs\RouterPanel\engines\firefox\firefox.exe"),
                        Path.Combine(LocalAppData, @"Programs\RouterPanel\_internal\engines\firefox\firefox.exe"),
                        Path.Combine(roaming, @"RouterPanel\isolation\engines\firefox\firefox.exe"),
                        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Mozilla Firefox\firefox.exe")
                    }
                    : new[] {
                        Path.Combine(parentDir, @"engines\fp_chromium\chrome.exe"),
                        Path.Combine(hostDir, @"engines\fp_chromium\chrome.exe"),
                        Path.Combine(LocalAppData, @"Programs\RouterPanel\engines\fp_chromium\chrome.exe"),
                        Path.Combine(LocalAppData, @"Programs\RouterPanel\_internal\engines\fp_chromium\chrome.exe"),
                        Path.Combine(roaming, @"RouterPanel\isolation\engines\fp_chromium\chrome.exe"),
                        Path.Combine(LocalAppData, @"RouterPanel\WindowsBrowser\chrome.exe"),
                        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Google\Chrome\Application\chrome.exe"),
                        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Microsoft\Edge\Application\msedge.exe")
                    };
                exePath = cands.FirstOrDefault(File.Exists) ?? "";
            }
            return new Dictionary<string, object> {
                { "id", kid },
                { "name", name },
                { "shortName", shortName },
                { "family", family },
                { "exePath", exePath },
                { "chromiumExtDir", chrExt },
                { "geckoExtDir", gkExt },
                { "language", string.IsNullOrEmpty(lang) ? "en-US" : lang },
                { "timezone", tz },
                { "ready", !string.IsNullOrEmpty(exePath) && File.Exists(exePath) }
            };
        }

        public static string LastWebKernelName = "";

        static void EnsureGeckoAutoConfig(string exePath, string gkExtDir)
        {
            try
            {
                if (string.IsNullOrEmpty(exePath) || string.IsNullOrEmpty(gkExtDir)) return;
                if (!File.Exists(Path.Combine(gkExtDir, "manifest.json"))) return;
                var appDir = Path.GetDirectoryName(exePath);
                if (string.IsNullOrEmpty(appDir)) return;
                // 仅对面板自有隔离 engines 目录写入 AutoConfig，绝不触碰用户系统火狐安装目录
                if (appDir.IndexOf(@"\engines\", StringComparison.OrdinalIgnoreCase) < 0) return;
                var prefDir = Path.Combine(appDir, @"defaults\pref");
                Directory.CreateDirectory(prefDir);
                var acJs = "//\npref(\"general.config.filename\", \"guardline.cfg\");\npref(\"general.config.obscure_value\", 0);\npref(\"general.config.sandbox_enabled\", false);\n";
                File.WriteAllBytes(Path.Combine(prefDir, "autoconfig.js"), Encoding.ASCII.GetBytes(acJs));
                var escExt = gkExtDir.Replace("\\", "\\\\").Replace("\"", "\\\"");
                var cfgJs = "// Guardline Gecko AutoConfig\ntry {\n"
                    + "  const _glSvc = (typeof Services !== 'undefined') ? Services : ChromeUtils.importESModule('resource://gre/modules/Services.sys.mjs').Services;\n"
                    + "  const { FileUtils } = ChromeUtils.importESModule('resource://gre/modules/FileUtils.sys.mjs');\n"
                    + "  const { AddonManager } = ChromeUtils.importESModule('resource://gre/modules/AddonManager.sys.mjs');\n"
                    + "  _glSvc.obs.addObserver(function() {\n"
                    + "    try { AddonManager.installTemporaryAddon(new FileUtils.File(\"" + escExt + "\")).catch(function(){}); } catch(e) {}\n"
                    + "  }, 'final-ui-startup');\n"
                    + "} catch(e) {}\n";
                File.WriteAllBytes(Path.Combine(appDir, "guardline.cfg"), new UTF8Encoding(false).GetBytes(cfgJs));
            }
            catch { }
        }

        static bool IsGeckoProfileLocked(string webProf)
        {
            var lk = Path.Combine(webProf, "parent.lock");
            if (!File.Exists(lk)) return false;
            try
            {
                using (var fs = new FileStream(lk, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) { }
                return false;
            }
            catch { return true; }
        }

        static void AttachHookToMsixDesktopAsync()
        {
            if (TestMode) return;
            new Thread(() =>
            {
                try
                {
                    var roaming = Env("CLAUDE_SWITCHER_ROAMING", Environment.SpecialFolder.ApplicationData);
                    var aiLauncher = Path.Combine(roaming, @"RouterPanel\isolation\GuardlineAiLauncher.exe");
                    if (!File.Exists(aiLauncher)) return;
                    var injected = new HashSet<int>();
                    for (int i = 0; i < 20; i++)
                    {
                        Thread.Sleep(150);
                        foreach (var dp in DesktopProcesses())
                        {
                            if (injected.Add(dp.Id))
                            {
                                try
                                {
                                    Process.Start(new ProcessStartInfo(aiLauncher, "--gl-inject-pid=" + dp.Id) { UseShellExecute = false, CreateNoWindow = true });
                                }
                                catch { }
                            }
                        }
                        if (injected.Count > 0 && i >= 6) break;
                    }
                }
                catch { }
            }) { IsBackground = true }.Start();
        }

        public static void LaunchWebInSelectedKernel(string url, string accountId = null)
        {
            Program.EnsureDirectSafe();
            if (string.IsNullOrEmpty(url)) url = "https://claude.ai/new";
            var k = GetSelectedBrowserKernel();
            LastWebKernelName = Convert.ToString(k["shortName"] ?? k["name"] ?? "独立浏览器");
            var exePath = Convert.ToString(k["exePath"] ?? "");
            var kid = Convert.ToString(k["id"] ?? "fp_chromium");
            var fam = Convert.ToString(k["family"] ?? "chromium");
            var lang = Convert.ToString(k["language"] ?? "en-US");
            var tz = Program.ActiveExitIpTimezone() ?? Convert.ToString(k["timezone"] ?? "");
            if (string.IsNullOrEmpty(accountId))
            {
                var am = ReadMarker(ActiveDir);
                accountId = am != null ? am[0] : "default";
            }
            var safeTag = Regex.Replace(accountId + "_" + kid, @"[^A-Za-z0-9_\-]", "_");
            var webProf = Path.Combine(ProfilesDir, "web-kernels", safeTag);
            Directory.CreateDirectory(webProf);
            if (fam == "gecko")
            {
                if (!IsGeckoProfileLocked(webProf))
                {
                    var ujs = new[] {
                        "user_pref(\"browser.shell.checkDefaultBrowser\", false);",
                        "user_pref(\"datareporting.policy.dataSubmissionPolicyBypassNotification\", true);",
                        "user_pref(\"trailhead.firstrun.didSeeAboutWelcome\", true);",
                        "user_pref(\"browser.aboutwelcome.enabled\", false);",
                        "user_pref(\"xpinstall.signatures.required\", false);",
                        "user_pref(\"network.http.http3.enable\", false);",
                        "user_pref(\"network.trr.mode\", 5);",
                        "user_pref(\"media.peerconnection.ice.default_address_only\", true);",
                        "user_pref(\"media.peerconnection.ice.no_host\", true);",
                        "user_pref(\"intl.accept_languages\", \"" + lang + ",en-US,en\");",
                        "user_pref(\"permissions.default.geo\", 2);",
                        "user_pref(\"geo.enabled\", false);",
                        "user_pref(\"network.protocol-handler.external.claude\", true);",
                        "user_pref(\"network.protocol-handler.warn-external.claude\", false);"
                    };
                    try { File.WriteAllText(Path.Combine(webProf, "user.js"), string.Join("\n", ujs) + "\n", Utf8); } catch { }
                }
                EnsureGeckoAutoConfig(exePath, Convert.ToString(k["geckoExtDir"] ?? ""));
            }
            if (TestMode)
            {
                LastLaunchMode = "web";
                return;
            }
            try { AllowSetForegroundWindow(-1); } catch { }

            if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
            {
                if (fam == "gecko")
                {
                    // Firefox 75+ 按 -profile 独立隔离远程通道；不加 -no-remote 以支持已运行火狐同配置无缝新开标签页
                    var gArgs = "-profile \"" + webProf + "\" \"" + url + "\"";
                    var psi = new ProcessStartInfo(exePath, gArgs) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(exePath) };
                    psi.EnvironmentVariables["GL_NO_URL_HOOK"] = "1";
                    if (!string.IsNullOrEmpty(tz)) psi.EnvironmentVariables["TZ"] = tz;
                    var pr = Process.Start(psi);
                    LastLaunchMode = "web";
                    WatchAndFocusPidAsync(pr != null ? pr.Id : 0, Path.GetFileName(exePath));
                    return;
                }
                else
                {
                    var uiLang = lang;
                    if (uiLang.StartsWith("zh-Hans", StringComparison.OrdinalIgnoreCase)) uiLang = "zh-CN";
                    else if (uiLang.StartsWith("zh-Hant", StringComparison.OrdinalIgnoreCase)) uiLang = "zh-TW";
                    else if (string.Equals(uiLang, "en", StringComparison.OrdinalIgnoreCase)) uiLang = "en-US";
                    var argList = new List<string> {
                        "--user-data-dir=\"" + webProf + "\"",
                        "--profile-directory=Default",
                        "--lang=" + uiLang,
                        "--accept-lang=" + uiLang + ",en",
                        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                        "--disable-quic",
                        "--no-first-run",
                        "--no-default-browser-check"
                    };
                    if (kid == "fp_chromium")
                    {
                        argList.Add("--disable-gpu-compositing");
                        if (!string.IsNullOrEmpty(tz)) argList.Add("--timezone=" + tz);
                    }
                    var chrExt = Convert.ToString(k["chromiumExtDir"] ?? "");
                    if (!string.IsNullOrEmpty(chrExt) && File.Exists(Path.Combine(chrExt, "manifest.json")))
                    {
                        argList.Add("--disable-features=DisableLoadExtensionCommandLineSwitch");
                        argList.Add("--load-extension=\"" + chrExt + "\"");
                    }
                    argList.Add("\"" + url + "\"");
                    var psi = new ProcessStartInfo(exePath, string.Join(" ", argList)) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(exePath) };
                    psi.EnvironmentVariables["GL_NO_URL_HOOK"] = "1";
                    if (!string.IsNullOrEmpty(tz)) psi.EnvironmentVariables["TZ"] = tz;
                    var pr = Process.Start(psi);
                    LastLaunchMode = "web";
                    WatchAndFocusPidAsync(pr != null ? pr.Id : 0, Path.GetFileName(exePath));
                    return;
                }
            }
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            LastLaunchMode = "web";
        }
        static string ProcessPath(Process p)
        {
            try { return p.MainModule.FileName; } catch { }
            var h = OpenProcess(0x1000, false, p.Id);   // PROCESS_QUERY_LIMITED_INFORMATION，打包应用也能查
            if (h == IntPtr.Zero) return null;
            try { var sb = new StringBuilder(1024); int n = sb.Capacity; return QueryFullProcessImageName(h, 0, sb, ref n) ? sb.ToString() : null; }
            finally { CloseHandle(h); }
        }
        static bool IsDesktopProcess(Process p)
        {
            var path = ProcessPath(p);
            if (string.IsNullOrEmpty(path)) return false;
            // MSIX 包版：不再要求先找到 Packages\Claude_* 数据文件夹（找不到时以前会认不出正在运行的 App，直接去搬它占用着的目录）
            return path.StartsWith(InstallDir + "\\", StringComparison.OrdinalIgnoreCase)
                || path.StartsWith(Path.Combine(LocalAppData, @"Programs\Claude") + "\\", StringComparison.OrdinalIgnoreCase)
                || path.StartsWith(Path.Combine(LocalAppData, @"Programs\AnthropicClaude") + "\\", StringComparison.OrdinalIgnoreCase)
                || path.StartsWith(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Claude") + "\\", StringComparison.OrdinalIgnoreCase)
                || path.StartsWith(ActiveDir + "\\", StringComparison.OrdinalIgnoreCase)
                || path.IndexOf("\\WindowsApps\\Claude_", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        static List<Process> DesktopProcesses()
        {
            var list = Process.GetProcessesByName("claude").Where(IsDesktopProcess).ToList();
            if (list.Count > 0) try { NoteRunning(list.Select(ProcessPath)); } catch { }
            return list;
        }

        public static bool IsRunning()
        {
            if (TestMode) return false;
            return DesktopProcesses().Count > 0;
        }

        // 桌面 App 及其启动的所有子进程（终端、Claude Code 会话等），它们可能占用数据目录
        static List<int> ProcessTree(IEnumerable<int> roots)
        {
            var children = new Dictionary<int, List<int>>();
            using (var s = new System.Management.ManagementObjectSearcher("SELECT ProcessId, ParentProcessId FROM Win32_Process"))
                foreach (System.Management.ManagementObject o in s.Get())
                {
                    int pid = Convert.ToInt32(o["ProcessId"]), ppid = Convert.ToInt32(o["ParentProcessId"]);
                    List<int> l;
                    if (!children.TryGetValue(ppid, out l)) children[ppid] = l = new List<int>();
                    l.Add(pid);
                }
            var result = new HashSet<int>(roots);
            var queue = new Queue<int>(result);
            int self = Process.GetCurrentProcess().Id;
            while (queue.Count > 0)
            {
                List<int> l;
                if (children.TryGetValue(queue.Dequeue(), out l))
                    foreach (var c in l)
                        if (c != self && result.Add(c)) queue.Enqueue(c);
            }
            return result.ToList();
        }

        public static void CloseForMaintenance() { CloseDesktop(); }

        static void CloseDesktop()
        {
            if (TestMode) return;
            var initial = DesktopProcesses();
            if (initial.Count == 0) return;
            List<int> tree;
            try { tree = ProcessTree(initial.Select(p => p.Id)); }
            catch { tree = new List<int>(); }
            bool sentClose = false;
            foreach (var p in initial)
                try { if (p.MainWindowHandle != IntPtr.Zero && p.CloseMainWindow()) sentClose = true; } catch { }
            if (sentClose)
            {
                for (int i = 0; i < 30 && DesktopProcesses().Count > 0; i++) Thread.Sleep(100);
            }
            foreach (var id in tree)
                try { Process.GetProcessById(id).Kill(); } catch { }
            foreach (var p in DesktopProcesses())
                try { p.Kill(); } catch { }
            for (int i = 0; i < 100 && DesktopProcesses().Count > 0; i++) Thread.Sleep(100);
            if (DesktopProcesses().Count > 0) throw new Exception("无法关闭桌面客户端，请手动退出（托盘图标右键 → Quit）后再试。");
            Thread.Sleep(500); // 等文件句柄释放
        }

        static string aumid;
        // MSIX 版的应用 ID（包系列名!应用名），用于通过 shell:AppsFolder 启动
        static string MsixAppId()
        {
            if (aumid != null) return aumid;
            var family = MsixPackageDir != null ? Path.GetFileName(MsixPackageDir) : seenFamily;
            string app = null;
            try
            {
                var psi = new ProcessStartInfo("powershell.exe", "-NoProfile -NonInteractive -Command \"$p=Get-AppxPackage | ? { $_.PackageFamilyName -eq '" + family + "' } | select -First 1; if($p){ ((Get-AppxPackageManifest $p).Package.Applications.Application | select -First 1).Id }\"")
                { UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true };
                using (var pr = Process.Start(psi)) { var o = pr.StandardOutput.ReadToEnd().Trim(); pr.WaitForExit(15000); if (o.Length > 0 && o.IndexOf(' ') < 0) app = o; }
            }
            catch { }
            aumid = family + "!" + (app ?? "Claude");
            return aumid;
        }

        public static string LastLaunchMode = "desktop";

        public static void LaunchDesktop()
        {
            LaunchDesktop("https://claude.ai/new");
        }

        public static void LaunchDesktop(string fallbackWebUrl)
        {
            Program.EnsureDirectSafe();
            if (TestMode)
            {
                LastLaunchMode = Environment.GetEnvironmentVariable("CLAUDE_SWITCHER_TEST_NO_EXE") == "1" && !string.IsNullOrEmpty(fallbackWebUrl) ? "web" : "desktop";
                return;
            }
            try { AllowSetForegroundWindow(-1); } catch { }
            var running = DesktopProcesses();
            if (running.Count > 0)
            {
                foreach (var rp in running)
                {
                    try
                    {
                        var hwnd = rp.MainWindowHandle;
                        if (hwnd != IntPtr.Zero)
                        {
                            BringHwndToFront(hwnd);
                            LastLaunchMode = "focus";
                            return;
                        }
                    }
                    catch { }
                }
            }
            if (MsixApp)
            {
                Process.Start(new ProcessStartInfo("explorer.exe", "shell:AppsFolder\\" + MsixAppId()) { UseShellExecute = true });
                LastLaunchMode = running.Count > 0 ? "focus" : "desktop";
                if (running.Count == 0) AttachHookToMsixDesktopAsync();
                WatchAndFocusDesktopAsync();
                return;
            }
            // 当前账号绑定 / 分配到的代理（桌面 App 不支持带账号密码的代理，只传地址）
            string args = "";
            try
            {
                var m = ReadMarker(ActiveDir);
                var px = m == null ? null : ProxyPool.For("d:" + m[0], "desktop");
                if (px != null) args = "--proxy-server=\"" + ProxyPool.HostPort(px) + "\"";
            }
            catch { }
            try
            {
                var ipTz = Program.ActiveExitIpTimezone();
                if (!string.IsNullOrEmpty(ipTz))
                {
                    args = (args + " --force-webrtc-ip-handling-policy=disable_non_proxied_udp").Trim();
                }
            }
            catch { }
            string exe = ClassicExe();
            if (exe == null && (MsixPackageDir != null || seenFamily != null))
            {
                // 传统版的程序已经不在了（升级成了 MSIX 版）：按 MSIX 版启动
                Process.Start(new ProcessStartInfo("explorer.exe", "shell:AppsFolder\\" + MsixAppId()) { UseShellExecute = true });
                LastLaunchMode = running.Count > 0 ? "focus" : "desktop";
                if (running.Count == 0) AttachHookToMsixDesktopAsync();
                WatchAndFocusDesktopAsync();
                return;
            }
            if (exe == null)
            {
                if (!string.IsNullOrEmpty(fallbackWebUrl))
                {
                    LaunchWebInSelectedKernel(fallbackWebUrl);
                    return;
                }
                throw new Exception("没有找到桌面客户端：既没有传统安装版（" + InstallDir + "），也没有找到 MSIX 包版。\n可点击「内核网页版打开」直接使用所选浏览器内核登录，或先安装桌面客户端。");
            }
            if (running.Count == 0)
            {
                try
                {
                    var roaming = Env("CLAUDE_SWITCHER_ROAMING", Environment.SpecialFolder.ApplicationData);
                    var aiLauncher = Path.Combine(roaming, @"RouterPanel\isolation\GuardlineAiLauncher.exe");
                    if (File.Exists(aiLauncher))
                    {
                        var lArgs = "--gl-target=\"" + exe + "\" --gl-port=0" + (args.Length > 0 ? " " + args : "");
                        Process.Start(new ProcessStartInfo(aiLauncher, lArgs) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(exe) });
                        LastLaunchMode = "desktop";
                        for (int i = 0; i < 8 && !IsRunning(); i++) Thread.Sleep(50);
                        WatchAndFocusDesktopAsync();
                        return;
                    }
                }
                catch { }
            }
            Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = true, WorkingDirectory = Path.GetDirectoryName(exe) });
            LastLaunchMode = running.Count > 0 ? "focus" : "desktop";
            if (running.Count == 0)
            {
                for (int i = 0; i < 8 && !IsRunning(); i++) Thread.Sleep(50);
            }
            WatchAndFocusDesktopAsync();
        }

        static void MoveRetry(string from, string to)
        {
            Exception last = null;
            for (int i = 0; i < 15; i++)
            {
                try { Directory.Move(from, to); return; }
                catch (IOException ex) { last = ex; }
                catch (UnauthorizedAccessException ex) { last = ex; }
                Thread.Sleep(700);
            }
            throw new Exception("本地客户端数据目录被占用，无法切换。\n请关闭打开着该目录的终端 / 资源管理器窗口后重试。\n(" + (last != null ? last.Message : "") + ")");
        }

        static readonly object SwitchLock = new object();

        // 切换到指定账号（仅当 openExplicit 为 true、即用户明确点击了「打开 / 切换并打开 / 创建并弹出登录」时才拉起程序；任何后台或纯切换操作绝不自动拉起）
        static void SwitchCore(Func<string> prepareTarget, bool openExplicit = false, string fallbackUrl = "https://claude.ai/new")
        {
            Program.EnsureDirectSafe();
            lock (SwitchLock)
            {
                LastLaunchMode = "none";
                Directory.CreateDirectory(ProfilesDir);
                var am = EnsureActiveMarker();
                string parked = null;
                if (am != null)
                {
                    parked = Path.Combine(ProfilesDir, am[0]);
                    if (Directory.Exists(parked)) throw new Exception("存档目录已存在，已停止：" + parked);
                }
                var target = prepareTarget();
                CloseDesktop();
                bool movedOut = false;
                try
                {
                    if (am != null) { MoveRetry(ActiveDir, parked); movedOut = true; }
                    else if (Directory.Exists(ActiveDir))
                    {
                        // ActiveDir 为之前删除唯一账号后保留本地会话与 MCP 配置的壳目录：把保留内容迁入新目标目录后再替换
                        CarryPreservedShellIntoTarget(ActiveDir, target);
                        DeleteDirRetry(ActiveDir);
                    }
                    MoveRetry(target, ActiveDir);
                    var m = ReadMarker(ActiveDir);
                    if (m != null) WriteMarker(ActiveDir, m[0], m[1]); // 刷新“上次使用”
                    LastSync = "";
                    if (parked != null && Settings.Bool("syncSessions"))
                    {
                        try { LastSync = SyncSessions(parked, ActiveDir); }
                        catch (Exception ex) { LastSync = "会话同步失败：" + ex.Message; }
                    }
                    if (parked != null && Settings.Bool("syncClientSettings"))
                    {
                        string r;
                        try { r = SyncClientSettings(parked, ActiveDir); }
                        catch (Exception ex) { r = "客户端设置同步失败：" + ex.Message; }
                        if (r.Length > 0) LastSync = LastSync.Length > 0 ? LastSync + "；" + r : r;
                    }
                }
                catch
                {
                    if (movedOut && !Directory.Exists(ActiveDir))
                        try { MoveRetry(parked, ActiveDir); } catch { }
                    throw;
                }
                if (openExplicit)
                {
                    try { LaunchDesktop(fallbackUrl); }
                    catch
                    {
                        if (!string.IsNullOrEmpty(fallbackUrl))
                            try { LaunchWebInSelectedKernel(fallbackUrl); } catch { }
                    }
                }
            }
        }

        // ---------- 会话同步：把上一个账号的会话记录带到新账号 ----------
        public static string LastSync = "";
        public static int[] LastCounts = new int[3];

        // 自动合并：启动时、每 5 分钟、切换后各合并一次；有新增才写日志
        public static void AutoMerge()
        {
            try
            {
                if (!Settings.Bool("autoMerge")) return;
                if (Load().Count < 2) return;
                var msg = MergeAll();
                if (LastCounts[0] + LastCounts[2] > 0) { } // 计数在 MergeAll 内累加
                if (msg.IndexOf("补齐 0 条") < 0 || msg.IndexOf("同步删除") >= 0) OpLog.Add("自动合并会话", "所有桌面账号", true, msg, 0);
            }
            catch (Exception ex) { OpLog.Add("自动合并会话", "所有桌面账号", false, ex.Message, 0); }
        }

        // 手动合并：所有账号存档两两互相同步会话（含删除标记），结果是每个账号都有全部会话
        public static string MergeAll()
        {
            lock (SwitchLock)
            {
                var profiles = Load();
                if (profiles.Count < 2) throw new Exception("至少需要两个桌面账号才能合并");
                // 合并只是往会话目录里新增文件，不需要也不再关闭桌面 App
                int copied = 0, ws = 0, removed = 0, skipped = 0;
                try
                {
                    foreach (var to in profiles)
                        foreach (var from in profiles)
                        {
                            if (from.Id == to.Id) continue;
                            if (TargetSessionDir(to.Dir) == null) { skipped++; continue; }
                            SyncSessions(from.Dir, to.Dir);
                            copied += LastCounts[0]; ws += LastCounts[1]; removed += LastCounts[2];
                        }
                }
                finally { }
                var msg = "已合并 " + profiles.Count + " 个账号：补齐 " + copied + " 条会话记录" + (ws > 0 ? "（含 " + ws + " 个临时工作区）" : "") + (removed > 0 ? "，同步删除 " + removed + " 条" : "");
                if (skipped > 0) msg += "；有账号还没登录过，已跳过";
                return msg;
            }
        }
        static readonly Regex CwdField = new Regex("\"(cwd|originCwd)\":\"((?:[^\"\\\\]|\\\\.)*)\"");

        // 新账号当前登录的 账号ID\组织ID 会话目录：桌面 App 只显示这个目录里的会话
        // 优先用 config.json 里的 lastKnownAccountUuid（当前登录账号）；其次用最近一次用量记录的组织
        static string TargetSessionDir(string profileDir)
        {
            var root = Path.Combine(profileDir, "claude-code-sessions");
            if (!Directory.Exists(root)) return null;
            string accId = null;
            try
            {
                var cfg = Path.Combine(profileDir, "config.json");
                if (File.Exists(cfg))
                {
                    var m = Regex.Match(File.ReadAllText(cfg, Encoding.UTF8), "\"lastKnownAccountUuid\"\\s*:\\s*\"([^\"]+)\"");
                    if (m.Success) accId = m.Groups[1].Value;
                }
            }
            catch { }
            var q = QuotaReader.Read(profileDir);
            if (accId != null)
            {
                var accDir = Path.Combine(root, accId);
                if (Directory.Exists(accDir))
                {
                    var orgs = Directory.GetDirectories(accDir);
                    if (orgs.Length > 0)
                    {
                        if (q != null && q.Org.Length > 0)
                        {
                            var hit = orgs.FirstOrDefault(d => string.Equals(Path.GetFileName(d), q.Org, StringComparison.OrdinalIgnoreCase));
                            if (hit != null) return hit;
                        }
                        return orgs.OrderByDescending(d => Directory.GetLastWriteTimeUtc(d)).First();
                    }
                }
            }
            var orgDirs = Directory.GetDirectories(root).SelectMany(a => Directory.GetDirectories(a)).ToList();
            if (orgDirs.Count == 0) return null;
            if (q != null && q.Org.Length > 0)
            {
                var hit = orgDirs.FirstOrDefault(d => string.Equals(Path.GetFileName(d), q.Org, StringComparison.OrdinalIgnoreCase));
                if (hit != null) return hit;
            }
            return orgDirs.OrderByDescending(d => Directory.GetLastWriteTimeUtc(d)).First();
        }
        static int CopyDir(string src, string dst, ref int budget)
        {
            int n = 0;
            Directory.CreateDirectory(dst);
            foreach (var f in Directory.GetFiles(src))
            {
                if (--budget < 0) throw new Exception("工作区文件太多，已跳过");
                var to = Path.Combine(dst, Path.GetFileName(f));
                if (!File.Exists(to)) { File.Copy(f, to); n++; }
            }
            foreach (var d in Directory.GetDirectories(src))
            {
                if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) continue;
                n += CopyDir(d, Path.Combine(dst, Path.GetFileName(d)), ref budget);
            }
            return n;
        }

        public static string SyncSessions(string fromDir, string toDir)
        {
            var target = TargetSessionDir(toDir);
            if (target == null) return "新账号还没有会话目录（首次登录后再切换一次即可同步）";
            var srcRoot = Path.Combine(fromDir, "claude-code-sessions");
            if (!Directory.Exists(srcRoot)) return "";
            var toRoot = Path.Combine(toDir, "claude-code-sessions");
            // 只算目标目录（当前登录账号）里已有的：别的账号目录里有同名文件，当前账号一样看不到
            var existing = new HashSet<string>(Directory.GetFiles(target, "local_*.json").Select(Path.GetFileName), StringComparer.OrdinalIgnoreCase);
            int copied = 0, ws = 0, removed = 0;
            // 删除同步：两边任意一边删过的会话，都按已删除处理
            var deleted = Sessions.DeletedIds(new[] { fromDir, toDir });
            foreach (var id in deleted)
            {
                if (!Sessions.SafeFiles(toRoot, "deleted_" + id).Any())
                    try { File.WriteAllText(Path.Combine(target, "deleted_" + id), ((long)(DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalMilliseconds).ToString()); } catch { }
                foreach (var f in Sessions.SafeFiles(toRoot, "local_" + id + ".json").ToList())
                    try { File.Delete(f); removed++; existing.Remove(Path.GetFileName(f)); } catch { }
            }
            var wsPrefix = Path.Combine(ActiveDir, "scratch-workspaces") + "\\";
            foreach (var f in Directory.GetFiles(srcRoot, "local_*.json", SearchOption.AllDirectories))
            {
                var name = Path.GetFileName(f);
                if (existing.Contains(name)) continue;
                if (deleted.Contains(Path.GetFileNameWithoutExtension(name).Substring(6))) continue; // 已删除的不再复活
                File.Copy(f, Path.Combine(target, name));
                existing.Add(name); copied++;
                // 临时会话的工作目录在数据目录里，一起带过去，保证能继续对话
                try
                {
                    var head = File.ReadAllText(f, Encoding.UTF8);
                    var cut = head.IndexOf("\"remoteMcpServersConfig\"", StringComparison.Ordinal);
                    if (cut > 0) head = head.Substring(0, cut);
                    foreach (Match m in CwdField.Matches(head))
                    {
                        var cwd = m.Groups[2].Value.Replace("\\\\", "\\");
                        if (!cwd.StartsWith(wsPrefix, StringComparison.OrdinalIgnoreCase)) continue;
                        var rel = cwd.Substring(ActiveDir.Length).TrimStart('\\');
                        var src = Path.Combine(fromDir, rel); var dst = Path.Combine(toDir, rel);
                        if (Directory.Exists(src) && !Directory.Exists(dst))
                        {
                            int budget = 20000;
                            try { CopyDir(src, dst, ref budget); ws++; } catch { }
                        }
                    }
                }
                catch { }
            }
            // 同一个存档里还可能躺着别的（旧）账号目录下的会话：桌面 App 只显示当前登录账号目录里的，所以也一并补进来
            foreach (var f in Directory.GetFiles(toRoot, "local_*.json", SearchOption.AllDirectories))
            {
                if (string.Equals(Path.GetDirectoryName(f), target, StringComparison.OrdinalIgnoreCase)) continue;
                var nm = Path.GetFileName(f);
                if (existing.Contains(nm)) continue;
                if (deleted.Contains(Path.GetFileNameWithoutExtension(nm).Substring(6))) continue;
                try { File.Copy(f, Path.Combine(target, nm)); existing.Add(nm); copied++; } catch { }
            }
            LastCounts = new[] { copied, ws, removed };
            var msg = copied == 0 ? "会话记录已是最新" : "已同步 " + copied + " 条会话记录" + (ws > 0 ? "（含 " + ws + " 个临时工作区）" : "");
            return removed > 0 ? msg + "，同步删除 " + removed + " 条" : msg;
        }

        // ---------- 客户端设置同步：主题、界面缩放（字号）、窗口布局等，不含登录信息 ----------
        static readonly string[] ConfigKeys = {
            "userThemeMode", "windowControlsZoomFactor", "locale", "bootFrameLayout", "bootSidebarPlaceholder",
            "bootPlaceholderColors", "quickWindowPosition", "terminalCliPowerShellPath"
        };
        static readonly string[] WholeFiles = { "window-state.json", "Preferences", "ccd-session-presets.json", "claude_desktop_config.json" };

        public static string SyncClientSettings(string fromDir, string toDir)
        {
            var json = new System.Web.Script.Serialization.JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            int n = 0;
            // config.json 只合并白名单里的设置项（同一文件里还有登录令牌，绝不整体复制）
            var src = Path.Combine(fromDir, "config.json"); var dst = Path.Combine(toDir, "config.json");
            if (File.Exists(src))
            {
                var a = json.Deserialize<Dictionary<string, object>>(File.ReadAllText(src, Encoding.UTF8));
                var b = File.Exists(dst) ? json.Deserialize<Dictionary<string, object>>(File.ReadAllText(dst, Encoding.UTF8)) : new Dictionary<string, object>();
                bool changed = false;
                foreach (var k in ConfigKeys)
                {
                    object v;
                    if (a.TryGetValue(k, out v)) { b[k] = v; changed = true; n++; }
                }
                if (changed)
                {
                    if (File.Exists(dst)) File.Copy(dst, dst + ".bak", true);
                    File.WriteAllText(dst, json.Serialize(b), new UTF8Encoding(false));
                }
            }
            foreach (var f in WholeFiles)
            {
                var s = Path.Combine(fromDir, f);
                if (!File.Exists(s)) continue;
                File.Copy(s, Path.Combine(toDir, f), true);
                n++;
            }
            return n > 0 ? "已同步客户端设置（字号、主题、窗口布局等）" : "";
        }

        public static void SwitchTo(string id, bool forceLaunch = false, bool forceDesktop = false)
        {
            var am = EnsureActiveMarker();
            if (am != null && am[0] == id)
            {
                if (forceLaunch)
                {
                    if (forceDesktop) LaunchDesktop("https://claude.ai/new");
                    else LaunchPreferred(id);
                }
                else LastLaunchMode = "none";
                return;
            }
            var dir = FindStored(id);
            SwitchCore(() => dir, false);
            if (forceLaunch)
            {
                if (forceDesktop) LaunchDesktop("https://claude.ai/new");
                else LaunchPreferred(id);
            }
        }

        public static void AddNew(string remark, string loginMode = "auto", bool openNow = true)
        {
            if (string.IsNullOrWhiteSpace(remark)) remark = "新账号";
            bool forceWeb = string.Equals(loginMode, "web", StringComparison.OrdinalIgnoreCase)
                || (string.Equals(loginMode, "auto", StringComparison.OrdinalIgnoreCase) && (Settings.Bool("preferWebKernelOpen") || !IsDesktopInstalled));
            string createdId = null;
            SwitchCore(() =>
            {
                var am = ReadMarker(ActiveDir);
                var id = NewId(am != null ? am[0] : null);
                createdId = id;
                var dir = Path.Combine(ProfilesDir, id);
                Directory.CreateDirectory(dir);
                WriteMarker(dir, id, remark.Trim(), forceWeb ? "web" : "desktop");
                // 共用 MCP / 偏好配置，登录信息不复制
                foreach (var f in new[] { "claude_desktop_config.json" })
                {
                    var src = Path.Combine(ActiveDir, f);
                    if (File.Exists(src)) File.Copy(src, Path.Combine(dir, f));
                }
                return dir;
            }, openNow && !forceWeb, "https://claude.ai/login");
            if (openNow && forceWeb)
            {
                LaunchWebInSelectedKernel("https://claude.ai/login", createdId);
            }
        }

        static string FindStored(string id)
        {
            if (Directory.Exists(ProfilesDir))
                foreach (var d in Directory.GetDirectories(ProfilesDir))
                {
                    var m = ReadMarker(d);
                    if (m != null && m[0] == id) return d;
                }
            throw new Exception("找不到这个账号的存档");
        }

        static string FindAny(string id)
        {
            var am = EnsureActiveMarker();
            if (am != null && am[0] == id) return ActiveDir;
            return FindStored(id);
        }

        public static void Rename(string id, string remark)
        {
            if (string.IsNullOrWhiteSpace(remark)) return;
            var dir = FindAny(id);
            var m = ReadMarker(dir);
            var t = File.GetLastWriteTime(Path.Combine(dir, Marker));
            WriteMarker(dir, m[0], remark.Trim());
            File.SetLastWriteTime(Path.Combine(dir, Marker), t);
        }

        static void DeleteDirRetry(string dir)
        {
            Exception last = null;
            for (int i = 0; i < 12; i++)
            {
                try { if (Directory.Exists(dir)) Directory.Delete(dir, true); return; }
                catch (IOException ex) { last = ex; }
                catch (UnauthorizedAccessException ex) { last = ex; }
                Thread.Sleep(500);
            }
            throw new Exception("目录被占用，无法清理：" + (last != null ? last.Message : dir));
        }

        static void CarryPreservedShellIntoTarget(string shellDir, string targetDir)
        {
            if (!Directory.Exists(shellDir) || !Directory.Exists(targetDir)) return;
            foreach (var subName in new[] { "claude-code-sessions", "scratch-workspaces" })
            {
                var s = Path.Combine(shellDir, subName);
                var d = Path.Combine(targetDir, subName);
                if (Directory.Exists(s) && !Directory.Exists(d))
                {
                    try { Directory.Move(s, d); } catch { }
                }
            }
            foreach (var fName in new[] { "claude_desktop_config.json", "window-state.json", "ccd-session-presets.json", "config.json" })
            {
                var sf = Path.Combine(shellDir, fName);
                var df = Path.Combine(targetDir, fName);
                if (File.Exists(sf) && !File.Exists(df))
                {
                    try { File.Copy(sf, df, false); } catch { }
                }
            }
        }

        static void ClearActiveAuthKeepLocalSessions(string dir)
        {
            if (!Directory.Exists(dir)) return;
            Store.RemoveLinks(dir);
            if (Store.HasLinks(dir)) throw new Exception("目录里还有链接没拆除，已停止清理：" + dir);
            // 净化 config.json：只保留非登录类的界面偏好项，彻底清除令牌、账号 UUID 与邮箱
            var cfgPath = Path.Combine(dir, "config.json");
            Dictionary<string, object> safeCfg = null;
            if (File.Exists(cfgPath))
            {
                try
                {
                    var json = new System.Web.Script.Serialization.JavaScriptSerializer { MaxJsonLength = int.MaxValue };
                    var raw = json.Deserialize<Dictionary<string, object>>(File.ReadAllText(cfgPath, Encoding.UTF8));
                    if (raw != null)
                    {
                        safeCfg = new Dictionary<string, object>();
                        foreach (var k in ConfigKeys)
                        {
                            object v;
                            if (raw.TryGetValue(k, out v)) safeCfg[k] = v;
                        }
                    }
                }
                catch { }
            }
            var keepDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "claude-code-sessions", "scratch-workspaces" };
            var keepFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "claude_desktop_config.json", "window-state.json", "ccd-session-presets.json" };
            foreach (var sub in Directory.GetDirectories(dir))
            {
                if (keepDirs.Contains(Path.GetFileName(sub))) continue;
                DeleteDirRetry(sub);
            }
            foreach (var f in Directory.GetFiles(dir))
            {
                if (keepFiles.Contains(Path.GetFileName(f))) continue;
                try { File.SetAttributes(f, FileAttributes.Normal); } catch { }
                File.Delete(f);
            }
            if (safeCfg != null && safeCfg.Count > 0)
            {
                try
                {
                    var json = new System.Web.Script.Serialization.JavaScriptSerializer { MaxJsonLength = int.MaxValue };
                    File.WriteAllText(cfgPath, json.Serialize(safeCfg), new UTF8Encoding(false));
                }
                catch { }
            }
        }

        static void CloseWebKernelProcesses(string targetDir)
        {
            if (TestMode || string.IsNullOrEmpty(targetDir)) return;
            try
            {
                var norm = targetDir.TrimEnd('\\');
                using (var s = new System.Management.ManagementObjectSearcher("SELECT ProcessId, CommandLine FROM Win32_Process"))
                {
                    var killed = false;
                    foreach (System.Management.ManagementObject o in s.Get())
                    {
                        var cl = Convert.ToString(o["CommandLine"]);
                        if (!string.IsNullOrEmpty(cl) && cl.IndexOf(norm, StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            int pid = Convert.ToInt32(o["ProcessId"]);
                            if (pid != Process.GetCurrentProcess().Id)
                            {
                                try { Process.GetProcessById(pid).Kill(); killed = true; } catch { }
                            }
                        }
                    }
                    if (killed) Thread.Sleep(450);
                }
            }
            catch { }
        }

        static void DeleteWebKernelProfiles(string accountId)
        {
            if (string.IsNullOrEmpty(accountId)) return;
            try
            {
                var root = Path.Combine(ProfilesDir, "web-kernels");
                if (!Directory.Exists(root)) return;
                var prefix = Regex.Replace(accountId + "_", @"[^A-Za-z0-9_\-]", "_");
                foreach (var d in Directory.GetDirectories(root))
                {
                    if (Path.GetFileName(d).StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        CloseWebKernelProcesses(d);
                        EmailCache.Remove(d);
                        try { DeleteDirRetry(d); } catch { }
                    }
                }
            }
            catch { }
        }

        public static void Delete(string id)
        {
            lock (SwitchLock)
            {
                DeleteWebKernelProfiles(id);
                var am = EnsureActiveMarker();
                if (am != null && am[0] == id)
                {
                    DesktopProfile next = null;
                    if (Directory.Exists(ProfilesDir))
                    {
                        foreach (var d in Directory.GetDirectories(ProfilesDir))
                        {
                            var sm = ReadMarker(d);
                            if (sm != null && sm[0] != id)
                            {
                                var cand = Make(d, sm, false);
                                if (next == null || cand.LastUsed > next.LastUsed) next = cand;
                            }
                        }
                    }
                    CloseDesktop();
                    LastLaunchMode = "none";
                    EmailCache.Remove(ActiveDir);
                    LiveUsage.RemoveTier(id);
                    if (next != null)
                    {
                        if (Settings.Bool("syncSessions"))
                            try { SyncSessions(ActiveDir, next.Dir); } catch { }
                        if (Settings.Bool("syncClientSettings"))
                            try { SyncClientSettings(ActiveDir, next.Dir); } catch { }
                        Store.RemoveLinks(ActiveDir);
                        if (Store.HasLinks(ActiveDir)) throw new Exception("目录里还有链接没拆除，已停止删除：" + ActiveDir);
                        DeleteDirRetry(ActiveDir);
                        MoveRetry(next.Dir, ActiveDir);
                        var nm = ReadMarker(ActiveDir);
                        if (nm != null) WriteMarker(ActiveDir, nm[0], nm[1]);
                        // 删除账号时仅静默切回剩余存档，绝不自动弹窗启动 Claude 客户端或浏览器
                    }
                    else
                    {
                        ClearActiveAuthKeepLocalSessions(ActiveDir);
                    }
                    return;
                }
                var dir = FindStored(id);
                if (!dir.StartsWith(ProfilesDir + "\\", StringComparison.OrdinalIgnoreCase)) throw new Exception("路径异常，已停止");
                Store.RemoveLinks(dir);
                if (Store.HasLinks(dir)) throw new Exception("存档里还有链接没拆除，已停止删除：" + dir);
                EmailCache.Remove(dir);
                LiveUsage.RemoveTier(id);
                DeleteDirRetry(dir);
            }
        }

        public static void OpenDir(string id)
        {
            Process.Start("explorer.exe", "\"" + FindAny(id) + "\"");
        }
    }
}
