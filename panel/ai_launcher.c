#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wchar.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

/*
 * GuardlineAiLauncher.exe
 * Zero-window native launcher & OAuth browser-kernel router bound to Guardline Panel lifecycle:
 * 1) --gl-target="<exe>" [--gl-port=N] [--gl-cli] [--gl-wait]:
 *    - Resolves Squirrel stub launchers (e.g. %LOCALAPPDATA%\AnthropicClaude\claude.exe -> app-<latest>\claude.exe).
 *    - When Guardline Panel is running & IP region sync enabled: sets TZ=<iana_tz> and locale/WebRTC flags.
 *    - When Guardline Panel / Account Center is running: injects GuardlineTzHook.dll into 64-bit AI Desktop & CLI
 *      processes and sets BROWSER=<GuardlineAiLauncher.exe> so all OAuth / external HTTP(S) URLs route through
 *      the user's selected browser kernel instead of leaking to system default Chrome/Edge.
 * 2) --gl-open-url "<url>" OR direct BROWSER invocation ("GuardlineAiLauncher.exe" "https://..."):
 *    - Reads %APPDATA%\RouterPanel\isolation\browser_engine.json and opens <url> inside the user's selected
 *      browser kernel (Firefox / Fingerprint-Chromium / LibreWolf / Brave / Custom, etc.) using the active
 *      account's isolated profile directory (%APPDATA%\Claude-profiles\web-kernels\<account>_<kernel>).
 * 3) --gl-inject-pid=<pid>:
 *    - Best-effort post-launch GuardlineTzHook.dll attach for MSIX packaged desktop targets.
 */

static const wchar_t *skip_ws(const wchar_t *p) {
    while (*p == L' ' || *p == L'\t') p++;
    return p;
}

static const wchar_t *skip_argv0(const wchar_t *cmd) {
    const wchar_t *p = skip_ws(cmd);
    if (*p == L'"') {
        p++;
        while (*p && *p != L'"') p++;
        if (*p == L'"') p++;
    } else {
        while (*p && *p != L' ' && *p != L'\t') p++;
    }
    return skip_ws(p);
}

static const wchar_t *read_one_arg(const wchar_t *p, wchar_t *out, size_t cap) {
    p = skip_ws(p);
    size_t i = 0;
    if (*p == L'"') {
        p++;
        while (*p && *p != L'"' && i + 1 < cap) {
            out[i++] = *p++;
        }
        if (*p == L'"') p++;
    } else {
        while (*p && *p != L' ' && *p != L'\t' && i + 1 < cap) {
            out[i++] = *p++;
        }
    }
    out[i] = L'\0';
    return skip_ws(p);
}

static int parse_json_bool_true(const char *buf, const char *key) {
    const char *p = strstr(buf, key);
    if (!p) return 0;
    p += strlen(key);
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ':')) p++;
    return strncmp(p, "true", 4) == 0;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t encode_utf8_cp(uint32_t cp, char *out, size_t rem) {
    if (cp < 0x80) {
        if (rem < 1) return 0;
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        if (rem < 2) return 0;
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (rem < 3) return 0;
    out[0] = (char)(0xE0 | (cp >> 12));
    out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[2] = (char)(0x80 | (cp & 0x3F));
    return 3;
}

static int parse_json_str(const char *buf, const char *key, char *out, size_t cap) {
    out[0] = '\0';
    const char *p = strstr(buf, key);
    if (!p) return 0;
    p += strlen(key);
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (*p != ':') return 0;
    p++;
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (*p != '"') return 0;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) {
        if (*p == '\\' && p[1]) {
            p++;
            if (*p == 'n') { out[i++] = '\n'; p++; continue; }
            if (*p == 'r') { out[i++] = '\r'; p++; continue; }
            if (*p == 't') { out[i++] = '\t'; p++; continue; }
            if (*p == 'u') {
                int h0 = hex_val(p[1]), h1 = (h0 >= 0) ? hex_val(p[2]) : -1;
                int h2 = (h1 >= 0) ? hex_val(p[3]) : -1, h3 = (h2 >= 0) ? hex_val(p[4]) : -1;
                if (h3 >= 0) {
                    uint32_t cp = (uint32_t)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                    size_t w = encode_utf8_cp(cp, out + i, cap - 1 - i);
                    i += w;
                    p += 5;
                    continue;
                }
            }
        }
        out[i++] = *p++;
    }
    out[i] = '\0';
    return i > 0;
}

static int parse_json_wstr(const char *buf, const char *key, wchar_t *out_w, size_t cap_w) {
    out_w[0] = L'\0';
    char tmp[MAX_PATH * 6];
    if (!parse_json_str(buf, key, tmp, sizeof(tmp))) return 0;
    int n = MultiByteToWideChar(CP_UTF8, 0, tmp, -1, out_w, (int)cap_w - 1);
    if (n <= 0) return 0;
    out_w[cap_w - 1] = L'\0';
    return out_w[0] != L'\0';
}

static int is_safe_tz(const char *s) {
    if (!s || !s[0]) return 0;
    for (const char *p = s; *p; p++) {
        char c = *p;
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '/' || c == '_' || c == '-' || c == '+'))
            return 0;
    }
    return 1;
}

static int is_safe_locale(const char *s) {
    if (!s || !s[0]) return 0;
    for (const char *p = s; *p; p++) {
        char c = *p;
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return 0;
    }
    return 1;
}

static int file_exists_w(const wchar_t *p) {
    if (!p || !p[0]) return 0;
    DWORD attr = GetFileAttributesW(p);
    return (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY));
}

static int dir_exists_w(const wchar_t *p) {
    if (!p || !p[0]) return 0;
    DWORD attr = GetFileAttributesW(p);
    return (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY));
}

static DWORD read_small_file(const wchar_t *path, char *buf, DWORD cap) {
    buf[0] = '\0';
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD rd = 0;
    if (!ReadFile(hf, buf, cap - 1, &rd, NULL)) rd = 0;
    CloseHandle(hf);
    buf[rd] = '\0';
    return rd;
}

static int write_utf8_file(const wchar_t *path, const char *content) {
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD len = (DWORD)strlen(content), wr = 0;
    BOOL ok = WriteFile(hf, content, len, &wr, NULL);
    CloseHandle(hf);
    return ok && wr == len;
}

static const wchar_t *path_leaf(const wchar_t *path) {
    const wchar_t *s1 = wcsrchr(path, L'\\');
    const wchar_t *s2 = wcsrchr(path, L'/');
    if (s2 && (!s1 || s2 > s1)) s1 = s2;
    return s1 ? (s1 + 1) : path;
}

static void strip_trailing_slashes(wchar_t *s) {
    size_t n = wcslen(s);
    while (n > 3 && (s[n - 1] == L'\\' || s[n - 1] == L'/')) {
        s[--n] = L'\0';
    }
}

static void sanitize_tag_w(const wchar_t *in_s, wchar_t *out_s, size_t cap) {
    size_t j = 0;
    for (size_t i = 0; in_s[i] && j + 1 < cap; i++) {
        wchar_t c = in_s[i];
        if ((c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z') ||
            (c >= L'0' && c <= L'9') || c == L'_' || c == L'-') {
            out_s[j++] = c;
        } else {
            out_s[j++] = L'_';
        }
    }
    if (j == 0 && cap > 1) out_s[j++] = L'_';
    out_s[j] = L'\0';
}

static int has_named_mutex(const wchar_t *name) {
    if (!name || !name[0]) return 0;
    HANDLE hm = OpenMutexW(SYNCHRONIZE, FALSE, name);
    if (hm) {
        CloseHandle(hm);
        return 1;
    }
    return 0;
}

static int is_region_sync_mutex_alive(void) {
    const wchar_t *mutex_name = L"Local\\GuardlineRegionSyncActive";
    wchar_t custom_mutex[128];
    DWORD n_mtx = GetEnvironmentVariableW(L"GL_REGION_SYNC_MUTEX", custom_mutex, 127);
    if (n_mtx > 0 && n_mtx < 127) {
        mutex_name = custom_mutex;
    }
    return has_named_mutex(mutex_name);
}

static int is_panel_or_switcher_alive(void) {
    wchar_t custom_mtx[128];
    DWORD n_cm = GetEnvironmentVariableW(L"GL_PANEL_ALIVE_MUTEX", custom_mtx, 127);
    if (n_cm > 0 && n_cm < 127) {
        return has_named_mutex(custom_mtx);
    }
    if (has_named_mutex(L"Local\\GuardlinePanelRunning")) return 1;
    if (is_region_sync_mutex_alive()) return 1;
    if (has_named_mutex(L"ClaudeSwitcher_SingleInstance")) return 1;
    return 0;
}

static int read_active_exit_region(wchar_t *out_tz, size_t tz_cap, wchar_t *out_loc, size_t loc_cap) {
    out_tz[0] = L'\0';
    out_loc[0] = L'\0';
    wchar_t env_path[MAX_PATH * 2];
    env_path[0] = L'\0';
    DWORD n_ov = GetEnvironmentVariableW(L"GL_EXIT_REGION_ENV_FILE", env_path, (DWORD)(sizeof(env_path) / sizeof(env_path[0])));
    if (n_ov == 0 || n_ov >= (sizeof(env_path) / sizeof(env_path[0]))) {
        wchar_t appdata[MAX_PATH * 2];
        DWORD n_ap = GetEnvironmentVariableW(L"APPDATA", appdata, (DWORD)(sizeof(appdata) / sizeof(appdata[0])));
        if (n_ap > 0 && n_ap < (sizeof(appdata) / sizeof(appdata[0]))) {
            _snwprintf(env_path, (sizeof(env_path) / sizeof(env_path[0])) - 1, L"%ls\\RouterPanel\\exit_region_env.json", appdata);
            env_path[(sizeof(env_path) / sizeof(env_path[0])) - 1] = L'\0';
        }
    }
    if (!env_path[0]) return 0;
    char json_buf[4096];
    if (read_small_file(env_path, json_buf, sizeof(json_buf)) == 0) return 0;
    if (!parse_json_bool_true(json_buf, "\"enabled\"")) return 0;
    char tz_a[96], loc_a[32];
    int ok = 0;
    if (parse_json_str(json_buf, "\"tz\"", tz_a, sizeof(tz_a)) && is_safe_tz(tz_a)) {
        MultiByteToWideChar(CP_UTF8, 0, tz_a, -1, out_tz, (int)tz_cap - 1);
        out_tz[tz_cap - 1] = L'\0';
        ok = 1;
    }
    if (parse_json_str(json_buf, "\"locale\"", loc_a, sizeof(loc_a)) && is_safe_locale(loc_a)) {
        MultiByteToWideChar(CP_UTF8, 0, loc_a, -1, out_loc, (int)loc_cap - 1);
        out_loc[loc_cap - 1] = L'\0';
    }
    return ok;
}

static int is_gecko_profile_locked(const wchar_t *prof_dir) {
    wchar_t lock_p[MAX_PATH * 4];
    _snwprintf(lock_p, (sizeof(lock_p) / sizeof(lock_p[0])) - 1, L"%ls\\parent.lock", prof_dir);
    lock_p[(sizeof(lock_p) / sizeof(lock_p[0])) - 1] = L'\0';
    if (!file_exists_w(lock_p)) return 0;
    HANDLE hf = CreateFileW(lock_p, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        return 1; /* Held exclusively by running Firefox/Gecko */
    }
    CloseHandle(hf);
    return 0;
}

static void ensure_gecko_autoconfig(const wchar_t *exe_path, const wchar_t *gk_ext_dir) {
    if (!exe_path || !exe_path[0] || !gk_ext_dir || !gk_ext_dir[0]) return;
    wchar_t mf[MAX_PATH * 4];
    _snwprintf(mf, (sizeof(mf) / sizeof(mf[0])) - 1, L"%ls\\manifest.json", gk_ext_dir);
    mf[(sizeof(mf) / sizeof(mf[0])) - 1] = L'\0';
    if (!file_exists_w(mf)) return;

    wchar_t app_dir[MAX_PATH * 4];
    wcsncpy(app_dir, exe_path, (sizeof(app_dir) / sizeof(app_dir[0])) - 1);
    app_dir[(sizeof(app_dir) / sizeof(app_dir[0])) - 1] = L'\0';
    wchar_t *sl = wcsrchr(app_dir, L'\\');
    wchar_t *sl2 = wcsrchr(app_dir, L'/');
    if (sl2 && (!sl || sl2 > sl)) sl = sl2;
    if (!sl) return;
    *sl = L'\0';

    /* Only write AutoConfig inside Guardline-managed \engines\ directories, never system Firefox */
    wchar_t low_dir[MAX_PATH * 4];
    wcsncpy(low_dir, app_dir, (sizeof(low_dir) / sizeof(low_dir[0])) - 1);
    low_dir[(sizeof(low_dir) / sizeof(low_dir[0])) - 1] = L'\0';
    _wcslwr(low_dir);
    if (wcsstr(low_dir, L"\\engines\\") == NULL && wcsstr(low_dir, L"/engines/") == NULL) return;

    wchar_t pref_dir[MAX_PATH * 4];
    _snwprintf(pref_dir, (sizeof(pref_dir) / sizeof(pref_dir[0])) - 1, L"%ls\\defaults\\pref", app_dir);
    pref_dir[(sizeof(pref_dir) / sizeof(pref_dir[0])) - 1] = L'\0';
    SHCreateDirectoryExW(NULL, pref_dir, NULL);

    wchar_t ac_file[MAX_PATH * 4];
    _snwprintf(ac_file, (sizeof(ac_file) / sizeof(ac_file[0])) - 1, L"%ls\\autoconfig.js", pref_dir);
    ac_file[(sizeof(ac_file) / sizeof(ac_file[0])) - 1] = L'\0';
    write_utf8_file(ac_file,
        "//\npref(\"general.config.filename\", \"guardline.cfg\");\n"
        "pref(\"general.config.obscure_value\", 0);\n"
        "pref(\"general.config.sandbox_enabled\", false);\n");

    char ext_u8[MAX_PATH * 6];
    if (WideCharToMultiByte(CP_UTF8, 0, gk_ext_dir, -1, ext_u8, (int)sizeof(ext_u8) - 1, NULL, NULL) <= 0) return;
    ext_u8[sizeof(ext_u8) - 1] = '\0';
    char esc_u8[MAX_PATH * 8];
    size_t j = 0;
    for (size_t i = 0; ext_u8[i] && j + 3 < sizeof(esc_u8); i++) {
        if (ext_u8[i] == '\\' || ext_u8[i] == '"') esc_u8[j++] = '\\';
        esc_u8[j++] = ext_u8[i];
    }
    esc_u8[j] = '\0';

    char cfg_js[MAX_PATH * 8 + 1024];
    _snprintf(cfg_js, sizeof(cfg_js) - 1,
        "// Guardline Gecko AutoConfig\ntry {\n"
        "  const _glSvc = (typeof Services !== 'undefined') ? Services : ChromeUtils.importESModule('resource://gre/modules/Services.sys.mjs').Services;\n"
        "  const { FileUtils } = ChromeUtils.importESModule('resource://gre/modules/FileUtils.sys.mjs');\n"
        "  const { AddonManager } = ChromeUtils.importESModule('resource://gre/modules/AddonManager.sys.mjs');\n"
        "  _glSvc.obs.addObserver(function() {\n"
        "    try { AddonManager.installTemporaryAddon(new FileUtils.File(\"%s\")).catch(function(){}); } catch(e) {}\n"
        "  }, 'final-ui-startup');\n"
        "} catch(e) {}\n", esc_u8);
    cfg_js[sizeof(cfg_js) - 1] = '\0';

    wchar_t cfg_file[MAX_PATH * 4];
    _snwprintf(cfg_file, (sizeof(cfg_file) / sizeof(cfg_file[0])) - 1, L"%ls\\guardline.cfg", app_dir);
    cfg_file[(sizeof(cfg_file) / sizeof(cfg_file[0])) - 1] = L'\0';
    write_utf8_file(cfg_file, cfg_js);
}

static void resolve_claude_profiles_root_and_account(wchar_t *out_profiles_dir, size_t prof_cap,
                                                     wchar_t *out_acc_id, size_t acc_cap) {
    wchar_t roaming[MAX_PATH * 2], local_app[MAX_PATH * 2];
    roaming[0] = L'\0';
    local_app[0] = L'\0';
    if (!GetEnvironmentVariableW(L"CLAUDE_SWITCHER_ROAMING", roaming, (DWORD)(sizeof(roaming) / sizeof(roaming[0])) - 1)) {
        GetEnvironmentVariableW(L"APPDATA", roaming, (DWORD)(sizeof(roaming) / sizeof(roaming[0])) - 1);
    }
    if (!GetEnvironmentVariableW(L"CLAUDE_SWITCHER_LOCALAPPDATA", local_app, (DWORD)(sizeof(local_app) / sizeof(local_app[0])) - 1)) {
        GetEnvironmentVariableW(L"LOCALAPPDATA", local_app, (DWORD)(sizeof(local_app) / sizeof(local_app[0])) - 1);
    }

    wchar_t appdata_base[MAX_PATH * 2];
    wcsncpy(appdata_base, roaming, (sizeof(appdata_base) / sizeof(appdata_base[0])) - 1);
    appdata_base[(sizeof(appdata_base) / sizeof(appdata_base[0])) - 1] = L'\0';

    wchar_t forced_ap[MAX_PATH * 2];
    if (GetEnvironmentVariableW(L"CLAUDE_SWITCHER_APPDATA", forced_ap, (DWORD)(sizeof(forced_ap) / sizeof(forced_ap[0])) - 1) > 0) {
        wcsncpy(appdata_base, forced_ap, (sizeof(appdata_base) / sizeof(appdata_base[0])) - 1);
        appdata_base[(sizeof(appdata_base) / sizeof(appdata_base[0])) - 1] = L'\0';
    } else if (local_app[0]) {
        /* If MSIX package dir has .cs-profile and roaming\Claude does not, use MSIX Roaming root */
        wchar_t real_mk[MAX_PATH * 4];
        _snwprintf(real_mk, (sizeof(real_mk) / sizeof(real_mk[0])) - 1, L"%ls\\Claude\\.cs-profile", roaming);
        real_mk[(sizeof(real_mk) / sizeof(real_mk[0])) - 1] = L'\0';
        if (!file_exists_w(real_mk)) {
            wchar_t pat[MAX_PATH * 4];
            _snwprintf(pat, (sizeof(pat) / sizeof(pat[0])) - 1, L"%ls\\Packages\\Claude_*", local_app);
            pat[(sizeof(pat) / sizeof(pat[0])) - 1] = L'\0';
            WIN32_FIND_DATAW fd;
            HANDLE hf = FindFirstFileW(pat, &fd);
            if (hf != INVALID_HANDLE_VALUE) {
                do {
                    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                    wchar_t cand_mk[MAX_PATH * 4];
                    _snwprintf(cand_mk, (sizeof(cand_mk) / sizeof(cand_mk[0])) - 1,
                               L"%ls\\Packages\\%ls\\LocalCache\\Roaming\\Claude\\.cs-profile", local_app, fd.cFileName);
                    cand_mk[(sizeof(cand_mk) / sizeof(cand_mk[0])) - 1] = L'\0';
                    if (file_exists_w(cand_mk)) {
                        _snwprintf(appdata_base, (sizeof(appdata_base) / sizeof(appdata_base[0])) - 1,
                                   L"%ls\\Packages\\%ls\\LocalCache\\Roaming", local_app, fd.cFileName);
                        appdata_base[(sizeof(appdata_base) / sizeof(appdata_base[0])) - 1] = L'\0';
                        break;
                    }
                } while (FindNextFileW(hf, &fd));
                FindClose(hf);
            }
        }
    }

    _snwprintf(out_profiles_dir, prof_cap - 1, L"%ls\\Claude-profiles", appdata_base);
    out_profiles_dir[prof_cap - 1] = L'\0';

    /* 1) Check isolated CLI account (CLAUDE_CONFIG_DIR) */
    wchar_t cli_cfg[MAX_PATH * 2];
    DWORD n_cli = GetEnvironmentVariableW(L"CLAUDE_CONFIG_DIR", cli_cfg, (DWORD)(sizeof(cli_cfg) / sizeof(cli_cfg[0])) - 1);
    if (n_cli > 0 && n_cli < (sizeof(cli_cfg) / sizeof(cli_cfg[0])) - 1) {
        cli_cfg[n_cli] = L'\0';
        strip_trailing_slashes(cli_cfg);
        const wchar_t *leaf = path_leaf(cli_cfg);
        if (leaf && leaf[0] && _wcsicmp(leaf, L".claude") != 0) {
            _snwprintf(out_acc_id, acc_cap - 1, L"cli_%ls", leaf);
            out_acc_id[acc_cap - 1] = L'\0';
            return;
        }
    }

    /* 2) Check active Desktop .cs-profile */
    wchar_t mk_path[MAX_PATH * 4];
    _snwprintf(mk_path, (sizeof(mk_path) / sizeof(mk_path[0])) - 1, L"%ls\\Claude\\.cs-profile", appdata_base);
    mk_path[(sizeof(mk_path) / sizeof(mk_path[0])) - 1] = L'\0';
    char mk_buf[512];
    if (read_small_file(mk_path, mk_buf, sizeof(mk_buf)) > 0) {
        char *p = mk_buf;
        if ((unsigned char)p[0] == 0xEF && (unsigned char)p[1] == 0xBB && (unsigned char)p[2] == 0xBF) p += 3;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        char line1[128];
        size_t i = 0;
        while (*p && *p != '\r' && *p != '\n' && i + 1 < sizeof(line1)) {
            line1[i++] = *p++;
        }
        while (i > 0 && (line1[i - 1] == ' ' || line1[i - 1] == '\t')) i--;
        line1[i] = '\0';
        if (line1[0]) {
            MultiByteToWideChar(CP_UTF8, 0, line1, -1, out_acc_id, (int)acc_cap - 1);
            out_acc_id[acc_cap - 1] = L'\0';
            return;
        }
    }

    wcsncpy(out_acc_id, L"default", acc_cap - 1);
    out_acc_id[acc_cap - 1] = L'\0';
}

static int open_url_in_selected_kernel(const wchar_t *raw_url) {
    if (!raw_url) return 2;
    const wchar_t *u = skip_ws(raw_url);
    if (_wcsnicmp(u, L"https://", 8) != 0 && _wcsnicmp(u, L"http://", 7) != 0) return 2;
    for (const wchar_t *c = u; *c; c++) {
        if (*c == L'"' || *c == L'\r' || *c == L'\n') return 2;
    }

    wchar_t roaming[MAX_PATH * 2], local_app[MAX_PATH * 2], pf[MAX_PATH * 2], pf86[MAX_PATH * 2];
    roaming[0] = local_app[0] = pf[0] = pf86[0] = L'\0';
    if (!GetEnvironmentVariableW(L"CLAUDE_SWITCHER_ROAMING", roaming, (DWORD)(sizeof(roaming) / sizeof(roaming[0])) - 1)) {
        GetEnvironmentVariableW(L"APPDATA", roaming, (DWORD)(sizeof(roaming) / sizeof(roaming[0])) - 1);
    }
    GetEnvironmentVariableW(L"LOCALAPPDATA", local_app, (DWORD)(sizeof(local_app) / sizeof(local_app[0])) - 1);
    GetEnvironmentVariableW(L"ProgramFiles", pf, (DWORD)(sizeof(pf) / sizeof(pf[0])) - 1);
    GetEnvironmentVariableW(L"ProgramFiles(x86)", pf86, (DWORD)(sizeof(pf86) / sizeof(pf86[0])) - 1);

    wchar_t eng_json[MAX_PATH * 4];
    eng_json[0] = L'\0';
    if (!GetEnvironmentVariableW(L"GL_BROWSER_ENGINE_JSON", eng_json, (DWORD)(sizeof(eng_json) / sizeof(eng_json[0])) - 1)) {
        _snwprintf(eng_json, (sizeof(eng_json) / sizeof(eng_json[0])) - 1,
                   L"%ls\\RouterPanel\\isolation\\browser_engine.json", roaming);
        eng_json[(sizeof(eng_json) / sizeof(eng_json[0])) - 1] = L'\0';
    }

    wchar_t kid[64], family[32], exe_path[MAX_PATH * 4], chr_ext[MAX_PATH * 4], gk_ext[MAX_PATH * 4], lang[32], tz[96];
    wcsncpy(kid, L"fp_chromium", 63); kid[63] = L'\0';
    wcsncpy(family, L"chromium", 31); family[31] = L'\0';
    exe_path[0] = L'\0';
    _snwprintf(chr_ext, (sizeof(chr_ext) / sizeof(chr_ext[0])) - 1,
               L"%ls\\RouterPanel\\isolation\\extensions\\Claude-区域环境插件", roaming);
    chr_ext[(sizeof(chr_ext) / sizeof(chr_ext[0])) - 1] = L'\0';
    _snwprintf(gk_ext, (sizeof(gk_ext) / sizeof(gk_ext[0])) - 1,
               L"%ls\\RouterPanel\\isolation\\extensions\\Claude-区域环境插件-Gecko", roaming);
    gk_ext[(sizeof(gk_ext) / sizeof(gk_ext[0])) - 1] = L'\0';
    wcsncpy(lang, L"en-US", 31); lang[31] = L'\0';
    tz[0] = L'\0';
    int is_fp = 0;

    char jbuf[16384];
    if (read_small_file(eng_json, jbuf, sizeof(jbuf)) > 0) {
        wchar_t tmp_w[MAX_PATH * 4];
        if (parse_json_wstr(jbuf, "\"kernel_id\"", tmp_w, 64)) wcsncpy(kid, tmp_w, 63);
        if (parse_json_wstr(jbuf, "\"family\"", tmp_w, 32)) wcsncpy(family, tmp_w, 31);
        if (parse_json_wstr(jbuf, "\"exe_path\"", tmp_w, MAX_PATH * 4)) wcsncpy(exe_path, tmp_w, MAX_PATH * 4 - 1);
        if (parse_json_wstr(jbuf, "\"chromium_ext_dir\"", tmp_w, MAX_PATH * 4)) wcsncpy(chr_ext, tmp_w, MAX_PATH * 4 - 1);
        if (parse_json_wstr(jbuf, "\"gecko_ext_dir\"", tmp_w, MAX_PATH * 4)) wcsncpy(gk_ext, tmp_w, MAX_PATH * 4 - 1);
        if (parse_json_wstr(jbuf, "\"language\"", tmp_w, 32)) wcsncpy(lang, tmp_w, 31);
        if (parse_json_wstr(jbuf, "\"timezone\"", tmp_w, 96)) wcsncpy(tz, tmp_w, 95);
        is_fp = parse_json_bool_true(jbuf, "\"is_fp_chromium\"");
    }
    if (_wcsicmp(kid, L"fp_chromium") == 0) is_fp = 1;

    if (!file_exists_w(exe_path)) {
        exe_path[0] = L'\0';
        int want_gecko = (_wcsicmp(family, L"gecko") == 0 || _wcsicmp(kid, L"firefox") == 0);
        wchar_t cands[7][MAX_PATH * 4];
        int n_cands = 0;
        if (want_gecko) {
            if (local_app[0]) {
                _snwprintf(cands[n_cands++], MAX_PATH * 4 - 1, L"%ls\\Programs\\RouterPanel\\engines\\firefox\\firefox.exe", local_app);
                _snwprintf(cands[n_cands++], MAX_PATH * 4 - 1, L"%ls\\Programs\\RouterPanel\\_internal\\engines\\firefox\\firefox.exe", local_app);
            }
            if (roaming[0]) {
                _snwprintf(cands[n_cands++], MAX_PATH * 4 - 1, L"%ls\\RouterPanel\\isolation\\engines\\firefox\\firefox.exe", roaming);
            }
            if (pf[0]) {
                _snwprintf(cands[n_cands++], MAX_PATH * 4 - 1, L"%ls\\Mozilla Firefox\\firefox.exe", pf);
            }
        } else {
            if (local_app[0]) {
                _snwprintf(cands[n_cands++], MAX_PATH * 4 - 1, L"%ls\\Programs\\RouterPanel\\engines\\fp_chromium\\chrome.exe", local_app);
                _snwprintf(cands[n_cands++], MAX_PATH * 4 - 1, L"%ls\\Programs\\RouterPanel\\_internal\\engines\\fp_chromium\\chrome.exe", local_app);
                _snwprintf(cands[n_cands++], MAX_PATH * 4 - 1, L"%ls\\RouterPanel\\WindowsBrowser\\chrome.exe", local_app);
            }
            if (roaming[0]) {
                _snwprintf(cands[n_cands++], MAX_PATH * 4 - 1, L"%ls\\RouterPanel\\isolation\\engines\\fp_chromium\\chrome.exe", roaming);
            }
            if (pf[0]) {
                _snwprintf(cands[n_cands++], MAX_PATH * 4 - 1, L"%ls\\Google\\Chrome\\Application\\chrome.exe", pf);
            }
            if (pf86[0]) {
                _snwprintf(cands[n_cands++], MAX_PATH * 4 - 1, L"%ls\\Microsoft\\Edge\\Application\\msedge.exe", pf86);
            }
        }
        for (int i = 0; i < n_cands; i++) {
            cands[i][MAX_PATH * 4 - 1] = L'\0';
            if (file_exists_w(cands[i])) {
                wcsncpy(exe_path, cands[i], MAX_PATH * 4 - 1);
                exe_path[MAX_PATH * 4 - 1] = L'\0';
                break;
            }
        }
    }

    /* Override timezone with active exit IP timezone if IP sync is active */
    if (is_region_sync_mutex_alive()) {
        wchar_t ip_tz[96], ip_loc[32];
        if (read_active_exit_region(ip_tz, 96, ip_loc, 32) && ip_tz[0] && _wcsicmp(ip_tz, L"Asia/Shanghai") != 0) {
            wcsncpy(tz, ip_tz, 95);
            tz[95] = L'\0';
        }
    }

    SetEnvironmentVariableW(L"GL_NO_URL_HOOK", L"1");
    if (tz[0]) SetEnvironmentVariableW(L"TZ", tz);
    AllowSetForegroundWindow((DWORD)-1);

    if (!exe_path[0] || !file_exists_w(exe_path)) {
        ShellExecuteW(NULL, L"open", u, NULL, NULL, SW_SHOWNORMAL);
        return 0;
    }

    wchar_t profiles_dir[MAX_PATH * 4], acc_id[128], raw_tag[256], safe_tag[256], web_prof[MAX_PATH * 4];
    resolve_claude_profiles_root_and_account(profiles_dir, MAX_PATH * 4, acc_id, 128);
    _snwprintf(raw_tag, 255, L"%ls_%ls", acc_id, kid);
    raw_tag[255] = L'\0';
    sanitize_tag_w(raw_tag, safe_tag, 256);
    _snwprintf(web_prof, MAX_PATH * 4 - 1, L"%ls\\web-kernels\\%ls", profiles_dir, safe_tag);
    web_prof[MAX_PATH * 4 - 1] = L'\0';
    SHCreateDirectoryExW(NULL, web_prof, NULL);

    wchar_t work_dir[MAX_PATH * 4];
    wcsncpy(work_dir, exe_path, MAX_PATH * 4 - 1);
    work_dir[MAX_PATH * 4 - 1] = L'\0';
    wchar_t *sl = wcsrchr(work_dir, L'\\');
    wchar_t *sl2 = wcsrchr(work_dir, L'/');
    if (sl2 && (!sl || sl2 > sl)) sl = sl2;
    if (sl) *sl = L'\0'; else work_dir[0] = L'\0';

    wchar_t *cmd_buf = (wchar_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 32768 * sizeof(wchar_t));
    if (!cmd_buf) return 3;

    if (_wcsicmp(family, L"gecko") == 0) {
        if (!is_gecko_profile_locked(web_prof)) {
            char lang_u8[64];
            if (WideCharToMultiByte(CP_UTF8, 0, lang[0] ? lang : L"en-US", -1, lang_u8, 63, NULL, NULL) <= 0) {
                strcpy(lang_u8, "en-US");
            }
            char ujs[2048];
            _snprintf(ujs, sizeof(ujs) - 1,
                "user_pref(\"browser.shell.checkDefaultBrowser\", false);\n"
                "user_pref(\"datareporting.policy.dataSubmissionPolicyBypassNotification\", true);\n"
                "user_pref(\"trailhead.firstrun.didSeeAboutWelcome\", true);\n"
                "user_pref(\"browser.aboutwelcome.enabled\", false);\n"
                "user_pref(\"xpinstall.signatures.required\", false);\n"
                "user_pref(\"network.http.http3.enable\", false);\n"
                "user_pref(\"network.trr.mode\", 5);\n"
                "user_pref(\"media.peerconnection.ice.default_address_only\", true);\n"
                "user_pref(\"media.peerconnection.ice.no_host\", true);\n"
                "user_pref(\"intl.accept_languages\", \"%s,en-US,en\");\n"
                "user_pref(\"permissions.default.geo\", 2);\n"
                "user_pref(\"geo.enabled\", false);\n"
                "user_pref(\"network.protocol-handler.external.claude\", true);\n"
                "user_pref(\"network.protocol-handler.warn-external.claude\", false);\n",
                lang_u8);
            ujs[sizeof(ujs) - 1] = '\0';
            wchar_t ujs_path[MAX_PATH * 4];
            _snwprintf(ujs_path, MAX_PATH * 4 - 1, L"%ls\\user.js", web_prof);
            ujs_path[MAX_PATH * 4 - 1] = L'\0';
            write_utf8_file(ujs_path, ujs);
        }
        ensure_gecko_autoconfig(exe_path, gk_ext);
        /* Omit -no-remote: Firefox 75+ isolates remote windows per -profile path, allowing new tabs in the same profile cleanly */
        _snwprintf(cmd_buf, 32767, L"\"%ls\" -profile \"%ls\" \"%ls\"", exe_path, web_prof, u);
    } else {
        wchar_t ui_lang[32];
        wcsncpy(ui_lang, lang[0] ? lang : L"en-US", 31);
        ui_lang[31] = L'\0';
        if (_wcsnicmp(ui_lang, L"zh-Hans", 7) == 0) wcscpy(ui_lang, L"zh-CN");
        else if (_wcsnicmp(ui_lang, L"zh-Hant", 7) == 0) wcscpy(ui_lang, L"zh-TW");
        else if (_wcsicmp(ui_lang, L"en") == 0) wcscpy(ui_lang, L"en-US");

        wchar_t fp_flags[256];
        fp_flags[0] = L'\0';
        if (is_fp) {
            if (tz[0]) _snwprintf(fp_flags, 255, L" --disable-gpu-compositing --timezone=%ls", tz);
            else wcscpy(fp_flags, L" --disable-gpu-compositing");
            fp_flags[255] = L'\0';
        }

        wchar_t ext_flags[MAX_PATH * 4 + 128];
        ext_flags[0] = L'\0';
        wchar_t chr_mf[MAX_PATH * 4];
        _snwprintf(chr_mf, MAX_PATH * 4 - 1, L"%ls\\manifest.json", chr_ext);
        chr_mf[MAX_PATH * 4 - 1] = L'\0';
        if (chr_ext[0] && file_exists_w(chr_mf)) {
            _snwprintf(ext_flags, (sizeof(ext_flags) / sizeof(ext_flags[0])) - 1,
                       L" --disable-features=DisableLoadExtensionCommandLineSwitch --load-extension=\"%ls\"", chr_ext);
            ext_flags[(sizeof(ext_flags) / sizeof(ext_flags[0])) - 1] = L'\0';
        }

        _snwprintf(cmd_buf, 32767,
            L"\"%ls\" --user-data-dir=\"%ls\" --profile-directory=Default --lang=%ls --accept-lang=%ls,en "
            L"--force-webrtc-ip-handling-policy=disable_non_proxied_udp --disable-quic --no-first-run "
            L"--no-default-browser-check%ls%ls \"%ls\"",
            exe_path, web_prof, ui_lang, ui_lang, fp_flags, ext_flags, u);
    }
    cmd_buf[32767] = L'\0';

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNORMAL;

    BOOL ok = CreateProcessW(exe_path, cmd_buf, NULL, NULL, FALSE, 0, NULL, work_dir[0] ? work_dir : NULL, &si, &pi);
    HeapFree(GetProcessHeap(), 0, cmd_buf);
    if (!ok) {
        ShellExecuteW(NULL, L"open", u, NULL, NULL, SW_SHOWNORMAL);
        return 0;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}

static void parse_semver4(const wchar_t *s, int out[4]) {
    out[0] = out[1] = out[2] = out[3] = 0;
    int idx = 0;
    while (*s && idx < 4) {
        if (*s >= L'0' && *s <= L'9') {
            int val = 0;
            while (*s >= L'0' && *s <= L'9') {
                val = val * 10 + (int)(*s - L'0');
                s++;
            }
            out[idx++] = val;
        } else {
            s++;
        }
    }
}

static int cmp_semver4(const int a[4], const int b[4]) {
    for (int i = 0; i < 4; i++) {
        if (a[i] != b[i]) return (a[i] > b[i]) ? 1 : -1;
    }
    return 0;
}

static void resolve_squirrel_app_exe(const wchar_t *in_target, wchar_t *out_target, size_t cap) {
    wcsncpy(out_target, in_target, cap - 1);
    out_target[cap - 1] = L'\0';

    const wchar_t *leaf = path_leaf(in_target);
    if (!leaf || !leaf[0]) return;

    wchar_t parent[MAX_PATH * 4];
    wcsncpy(parent, in_target, (sizeof(parent) / sizeof(parent[0])) - 1);
    parent[(sizeof(parent) / sizeof(parent[0])) - 1] = L'\0';
    wchar_t *sl = wcsrchr(parent, L'\\');
    wchar_t *sl2 = wcsrchr(parent, L'/');
    if (sl2 && (!sl || sl2 > sl)) sl = sl2;
    if (!sl) return;
    *sl = L'\0';

    const wchar_t *pleaf = path_leaf(parent);
    if (_wcsnicmp(pleaf, L"app-", 4) == 0) return;

    wchar_t pattern[MAX_PATH * 4];
    _snwprintf(pattern, (sizeof(pattern) / sizeof(pattern[0])) - 1, L"%ls\\app-*", parent);
    pattern[(sizeof(pattern) / sizeof(pattern[0])) - 1] = L'\0';

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;

    int has_best = 0;
    int best_ver[4] = {0, 0, 0, 0};
    wchar_t best_path[MAX_PATH * 4];
    best_path[0] = L'\0';

    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (_wcsnicmp(fd.cFileName, L"app-", 4) != 0) continue;
        wchar_t cand[MAX_PATH * 4];
        _snwprintf(cand, (sizeof(cand) / sizeof(cand[0])) - 1, L"%ls\\%ls\\%ls", parent, fd.cFileName, leaf);
        cand[(sizeof(cand) / sizeof(cand[0])) - 1] = L'\0';
        if (!file_exists_w(cand)) continue;
        int cur_ver[4];
        parse_semver4(fd.cFileName + 4, cur_ver);
        if (!has_best || cmp_semver4(cur_ver, best_ver) >= 0) {
            memcpy(best_ver, cur_ver, sizeof(best_ver));
            wcsncpy(best_path, cand, (sizeof(best_path) / sizeof(best_path[0])) - 1);
            best_path[(sizeof(best_path) / sizeof(best_path[0])) - 1] = L'\0';
            has_best = 1;
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);

    if (has_best && best_path[0]) {
        wcsncpy(out_target, best_path, cap - 1);
        out_target[cap - 1] = L'\0';
    }
}

static int is_pe_x64(const wchar_t *exe_path) {
    HANDLE hf = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    BYTE buf[1024];
    DWORD rd = 0;
    BOOL ok = ReadFile(hf, buf, sizeof(buf), &rd, NULL);
    CloseHandle(hf);
    if (!ok || rd < 64) return 0;
    if (buf[0] != 'M' || buf[1] != 'Z') return 0;
    uint32_t pe_off = *(const uint32_t *)(buf + 0x3C);
    if (pe_off + 6 > rd) return 0;
    if (buf[pe_off] != 'P' || buf[pe_off + 1] != 'E' || buf[pe_off + 2] != 0 || buf[pe_off + 3] != 0) return 0;
    uint16_t mach = *(const uint16_t *)(buf + pe_off + 4);
    return mach == 0x8664;
}

static int find_sibling_tz_hook_dll(wchar_t *out_dll, size_t cap) {
    out_dll[0] = L'\0';
    wchar_t self_path[MAX_PATH * 4];
    DWORD n = GetModuleFileNameW(NULL, self_path, (DWORD)(sizeof(self_path) / sizeof(self_path[0])) - 1);
    if (n == 0 || n >= (sizeof(self_path) / sizeof(self_path[0])) - 1) return 0;
    self_path[n] = L'\0';
    wchar_t *sl = wcsrchr(self_path, L'\\');
    wchar_t *sl2 = wcsrchr(self_path, L'/');
    if (sl2 && (!sl || sl2 > sl)) sl = sl2;
    if (!sl) return 0;
    *sl = L'\0';
    _snwprintf(out_dll, cap - 1, L"%ls\\GuardlineTzHook.dll", self_path);
    out_dll[cap - 1] = L'\0';
    return file_exists_w(out_dll);
}

static void inject_dll_into_process(HANDLE hProcess, const wchar_t *dll_path) {
    size_t cb = (wcslen(dll_path) + 1) * sizeof(wchar_t);
    LPVOID remote_mem = VirtualAllocEx(hProcess, NULL, cb, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_mem) return;
    SIZE_T written = 0;
    if (WriteProcessMemory(hProcess, remote_mem, dll_path, cb, &written) && written == cb) {
        HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
        LPTHREAD_START_ROUTINE pLoadLib = hK32 ? (LPTHREAD_START_ROUTINE)GetProcAddress(hK32, "LoadLibraryW") : NULL;
        if (pLoadLib) {
            HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, pLoadLib, remote_mem, 0, NULL);
            if (hThread) {
                WaitForSingleObject(hThread, 3500);
                CloseHandle(hThread);
            }
        }
    }
    VirtualFreeEx(hProcess, remote_mem, 0, MEM_RELEASE);
}

static void json_escape_wstr(const wchar_t *ws, char *out, size_t cap) {
    if (!cap) return;
    out[0] = '\0';
    if (!ws || !ws[0]) return;
    char utf8[1024];
    int n = WideCharToMultiByte(CP_UTF8, 0, ws, -1, utf8, (int)sizeof(utf8) - 1, NULL, NULL);
    if (n <= 0) return;
    utf8[sizeof(utf8) - 1] = '\0';
    size_t j = 0;
    for (size_t i = 0; utf8[i] && j + 2 < cap; i++) {
        unsigned char c = (unsigned char)utf8[i];
        if (c == '"' || c == '\\') {
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c >= 0x20) {
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
}

static int run_tz_hook_probe_child(void) {
    BOOL hook_loaded = (GetModuleHandleW(L"GuardlineTzHook.dll") != NULL);
    DYNAMIC_TIME_ZONE_INFORMATION dtzi;
    ZeroMemory(&dtzi, sizeof(dtzi));
    DWORD tz_id = GetDynamicTimeZoneInformation(&dtzi);

    TIME_ZONE_INFORMATION tzi;
    ZeroMemory(&tzi, sizeof(tzi));
    DWORD tz_id2 = GetTimeZoneInformation(&tzi);
    (void)tz_id2;

    SYSTEMTIME utc_st, loc_st;
    GetSystemTime(&utc_st);
    if (!SystemTimeToTzSpecificLocalTime(&tzi, &utc_st, &loc_st)) {
        GetLocalTime(&loc_st);
    }

    LONG eff_bias = dtzi.Bias;
    if (tz_id == TIME_ZONE_ID_DAYLIGHT) eff_bias += dtzi.DaylightBias;
    else if (tz_id == TIME_ZONE_ID_STANDARD) eff_bias += dtzi.StandardBias;
    int off_min = (int)(-eff_bias);
    int abs_min = off_min < 0 ? -off_min : off_min;
    char off_str[24];
    _snprintf(off_str, sizeof(off_str) - 1, "UTC%c%02d:%02d",
              off_min >= 0 ? '+' : '-', abs_min / 60, abs_min % 60);
    off_str[sizeof(off_str) - 1] = '\0';

    char time_str[40];
    _snprintf(time_str, sizeof(time_str) - 1, "%04u-%02u-%02u %02u:%02u:%02u",
              (unsigned)loc_st.wYear, (unsigned)loc_st.wMonth, (unsigned)loc_st.wDay,
              (unsigned)loc_st.wHour, (unsigned)loc_st.wMinute, (unsigned)loc_st.wSecond);
    time_str[sizeof(time_str) - 1] = '\0';

    wchar_t env_tz_w[128];
    env_tz_w[0] = L'\0';
    GetEnvironmentVariableW(L"TZ", env_tz_w, 127);

    wchar_t env_br_w[MAX_PATH * 2];
    env_br_w[0] = L'\0';
    DWORD nb = GetEnvironmentVariableW(L"BROWSER", env_br_w, (DWORD)(sizeof(env_br_w) / sizeof(env_br_w[0])) - 1);
    BOOL br_routed = (nb > 0 && wcsstr(env_br_w, L"GuardlineAiLauncher") != NULL);

    char key_u8[256], std_u8[256], tz_u8[256];
    json_escape_wstr(dtzi.TimeZoneKeyName, key_u8, sizeof(key_u8));
    json_escape_wstr(tz_id == TIME_ZONE_ID_DAYLIGHT ? dtzi.DaylightName : dtzi.StandardName, std_u8, sizeof(std_u8));
    json_escape_wstr(env_tz_w, tz_u8, sizeof(tz_u8));

    char json_buf[1536];
    int len = _snprintf(
        json_buf, sizeof(json_buf) - 1,
        "{\"ok\":true,\"hook_loaded\":%s,\"win_tz_key\":\"%s\",\"std_name\":\"%s\","
        "\"local_time\":\"%s\",\"utc_offset\":\"%s\",\"offset_min\":%d,"
        "\"env_tz\":\"%s\",\"browser_routed\":%s}\n",
        hook_loaded ? "true" : "false",
        key_u8, std_u8, time_str, off_str, off_min, tz_u8,
        br_routed ? "true" : "false"
    );
    if (len > 0) {
        json_buf[sizeof(json_buf) - 1] = '\0';
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        if (hOut && hOut != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hOut, json_buf, (DWORD)strlen(json_buf), &wr, NULL);
        }
    }
    return 0;
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, LPWSTR lpCmdLine, int nShowCmd) {
    (void)hInst; (void)hPrev; (void)lpCmdLine;
    const wchar_t *p = skip_argv0(GetCommandLineW());

    /* Mode 0: Hooked child probe (--gl-probe-child) returning real Win32 + TZ snapshot */
    if (wcsncmp(p, L"--gl-probe-child", 16) == 0 && (p[16] == L'\0' || p[16] == L' ' || p[16] == L'\t')) {
        return run_tz_hook_probe_child();
    }

    /* Mode A: Direct BROWSER env invocation: GuardlineAiLauncher.exe "https://..." */
    {
        const wchar_t *peek = (*p == L'"') ? (p + 1) : p;
        if (_wcsnicmp(peek, L"https://", 8) == 0 || _wcsnicmp(peek, L"http://", 7) == 0) {
            wchar_t url_buf[8192];
            read_one_arg(p, url_buf, sizeof(url_buf) / sizeof(url_buf[0]));
            return open_url_in_selected_kernel(url_buf);
        }
    }

    /* Mode B: Explicit --gl-open-url <url> or --gl-open-url=<url> */
    if (wcsncmp(p, L"--gl-open-url", 13) == 0 && (p[13] == L' ' || p[13] == L'\t' || p[13] == L'=')) {
        const wchar_t *rest = (p[13] == L'=') ? (p + 14) : skip_ws(p + 13);
        wchar_t url_buf[8192];
        read_one_arg(rest, url_buf, sizeof(url_buf) / sizeof(url_buf[0]));
        return open_url_in_selected_kernel(url_buf);
    }

    /* Mode C: Post-launch PID attach (--gl-inject-pid=<pid>) */
    if (wcsncmp(p, L"--gl-inject-pid=", 16) == 0) {
        DWORD pid = (DWORD)_wtoi(p + 16);
        wchar_t hook_dll[MAX_PATH * 4];
        if (pid > 0 && find_sibling_tz_hook_dll(hook_dll, sizeof(hook_dll) / sizeof(hook_dll[0]))) {
            HANDLE hp = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                    PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                                    FALSE, pid);
            if (hp) {
                inject_dll_into_process(hp, hook_dll);
                CloseHandle(hp);
                return 0;
            }
        }
        return 1;
    }

    wchar_t raw_target[MAX_PATH * 4];
    raw_target[0] = L'\0';
    int cdp_port = 0;
    int wait_for_exit = 0;
    int cli_mode = 0;

    for (;;) {
        if (wcsncmp(p, L"--gl-wait", 9) == 0 && (p[9] == L'\0' || p[9] == L' ' || p[9] == L'\t')) {
            wait_for_exit = 1;
            p = skip_ws(p + 9);
            continue;
        }
        if (wcsncmp(p, L"--gl-cli", 8) == 0 && (p[8] == L'\0' || p[8] == L' ' || p[8] == L'\t')) {
            cli_mode = 1;
            p = skip_ws(p + 8);
            continue;
        }
        if (wcsncmp(p, L"--gl-target=", 12) == 0 || wcsncmp(p, L"\"--gl-target=", 13) == 0) {
            int outer_q = (*p == L'"');
            p += outer_q ? 13 : 12;
            size_t i = 0;
            if (outer_q) {
                while (*p && *p != L'"' && i + 1 < (sizeof(raw_target) / sizeof(raw_target[0]))) {
                    raw_target[i++] = *p++;
                }
                if (*p == L'"') p++;
            } else if (*p == L'"') {
                p++;
                while (*p && *p != L'"' && i + 1 < (sizeof(raw_target) / sizeof(raw_target[0]))) {
                    raw_target[i++] = *p++;
                }
                if (*p == L'"') p++;
            } else {
                while (*p && *p != L' ' && *p != L'\t' && i + 1 < (sizeof(raw_target) / sizeof(raw_target[0]))) {
                    raw_target[i++] = *p++;
                }
            }
            raw_target[i] = L'\0';
            p = skip_ws(p);
            continue;
        }
        if (wcsncmp(p, L"--gl-port=", 10) == 0) {
            p += 10;
            cdp_port = _wtoi(p);
            while (*p && *p != L' ' && *p != L'\t') p++;
            p = skip_ws(p);
            continue;
        }
        break;
    }

    if (!raw_target[0]) {
        return 2;
    }

    int is_external_browser = 0;
    int is_gecko_browser = 0;
    int is_excluded_app = 0;
    {
        const wchar_t *leaf = path_leaf(raw_target);
        if (_wcsicmp(leaf, L"claude.exe") == 0) {
            cdp_port = 0;
        } else if (_wcsicmp(leaf, L"chrome.exe") == 0 || _wcsicmp(leaf, L"msedge.exe") == 0 || _wcsicmp(leaf, L"brave.exe") == 0 ||
                   _wcsicmp(leaf, L"vivaldi.exe") == 0 || _wcsicmp(leaf, L"opera.exe") == 0) {
            cdp_port = 0;
            is_external_browser = 1;
        } else if (_wcsicmp(leaf, L"firefox.exe") == 0 || _wcsicmp(leaf, L"librewolf.exe") == 0 || _wcsicmp(leaf, L"waterfox.exe") == 0 ||
                   _wcsicmp(leaf, L"floorp.exe") == 0 || _wcsicmp(leaf, L"zen.exe") == 0 || _wcsicmp(leaf, L"mullvadbrowser.exe") == 0) {
            cdp_port = 0;
            is_gecko_browser = 1;
        } else if (_wcsicmp(leaf, L"antigravity.exe") == 0 || _wcsicmp(leaf, L"antigravity ide.exe") == 0) {
            cdp_port = 0;
            is_excluded_app = 1;
        }
        if (wcsstr(raw_target, L"\\.local\\bin\\") != NULL || wcsstr(raw_target, L"/.local/bin/") != NULL) {
            cli_mode = 1;
            cdp_port = 0;
        }
    }

    wchar_t target[MAX_PATH * 4];
    if (!is_external_browser && !is_gecko_browser && !is_excluded_app && !cli_mode) {
        resolve_squirrel_app_exe(raw_target, target, sizeof(target) / sizeof(target[0]));
    } else {
        wcsncpy(target, raw_target, (sizeof(target) / sizeof(target[0])) - 1);
        target[(sizeof(target) / sizeof(target[0])) - 1] = L'\0';
    }

    const wchar_t *rest_args = p;

    wchar_t tz_w[96], loc_w[32];
    int sync_enabled = read_active_exit_region(tz_w, 96, loc_w, 32);
    int region_mutex_alive = is_region_sync_mutex_alive();
    int panel_alive = is_panel_or_switcher_alive();
    int active_now = (sync_enabled && region_mutex_alive && !is_excluded_app);

    /* Route CLI / AI child BROWSER env through GuardlineAiLauncher while Guardline is running */
    if (panel_alive && !is_external_browser && !is_gecko_browser && !is_excluded_app) {
        wchar_t self_exe[MAX_PATH * 4];
        DWORD ns = GetModuleFileNameW(NULL, self_exe, (DWORD)(sizeof(self_exe) / sizeof(self_exe[0])) - 1);
        if (ns > 0 && ns < (sizeof(self_exe) / sizeof(self_exe[0])) - 1) {
            self_exe[ns] = L'\0';
            SetEnvironmentVariableW(L"BROWSER", self_exe);
        }
    }

    wchar_t *cmd_buf = (wchar_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 32768 * sizeof(wchar_t));
    if (!cmd_buf) return 3;

    if (active_now && tz_w[0]) {
        SetEnvironmentVariableW(L"TZ", tz_w);
        wchar_t extra[1024];
        extra[0] = L'\0';
        if (is_external_browser) {
            if (wcsstr(rest_args, L"--disable-quic") == NULL) {
                wcscat(extra, L" --disable-quic");
            }
            if (wcsstr(rest_args, L"--force-webrtc-ip-handling-policy=") == NULL) {
                wcscat(extra, L" --force-webrtc-ip-handling-policy=disable_non_proxied_udp");
            }
            if (wcsstr(rest_args, L"--proxy-bypass-list=") == NULL) {
                wcscat(extra, L" --proxy-bypass-list=127.0.0.1;localhost;[::1];<local>");
            }
            if (loc_w[0] && wcsstr(rest_args, L"--accept-lang=") == NULL) {
                wchar_t base_w[16];
                size_t bi = 0;
                while (loc_w[bi] && loc_w[bi] != L'-' && loc_w[bi] != L'_' && bi + 1 < 16) {
                    base_w[bi] = loc_w[bi];
                    bi++;
                }
                base_w[bi] = L'\0';
                wcscat(extra, L" --accept-lang=");
                wcscat(extra, loc_w);
                if (base_w[0] && _wcsicmp(base_w, loc_w) != 0) {
                    wcscat(extra, L",");
                    wcscat(extra, base_w);
                }
            }
        } else if (!cli_mode && !is_gecko_browser) {
            if (cdp_port > 0 && wcsstr(rest_args, L"--remote-debugging-port=") == NULL) {
                wchar_t pbuf[64];
                _snwprintf(pbuf, 63, L" --remote-debugging-port=%d", cdp_port);
                pbuf[63] = L'\0';
                wcscat(extra, pbuf);
            }
            if (loc_w[0] && wcsstr(rest_args, L"--lang=") == NULL) {
                wcscat(extra, L" --lang=");
                wcscat(extra, loc_w);
            }
        }
        if (rest_args[0]) {
            _snwprintf(cmd_buf, 32767, L"\"%ls\" %ls%ls", target, rest_args, extra);
        } else {
            _snwprintf(cmd_buf, 32767, L"\"%ls\"%ls", target, extra);
        }
    } else {
        if (rest_args[0]) {
            _snwprintf(cmd_buf, 32767, L"\"%ls\" %ls", target, rest_args);
        } else {
            _snwprintf(cmd_buf, 32767, L"\"%ls\"", target);
        }
    }
    cmd_buf[32767] = L'\0';

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    if (!cli_mode) {
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_SHOWNORMAL;
    } else {
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!hOut || hOut == INVALID_HANDLE_VALUE) {
            AttachConsole(ATTACH_PARENT_PROCESS);
            hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        }
        if (hOut && hOut != INVALID_HANDLE_VALUE) {
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
            si.hStdOutput = hOut;
            si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        }
    }

    wchar_t target_dir[MAX_PATH * 4];
    target_dir[0] = L'\0';
    if (!cli_mode) {
        wcsncpy(target_dir, target, (sizeof(target_dir) / sizeof(target_dir[0])) - 1);
        target_dir[(sizeof(target_dir) / sizeof(target_dir[0])) - 1] = L'\0';
        wchar_t *sl = wcsrchr(target_dir, L'\\');
        wchar_t *sl2 = wcsrchr(target_dir, L'/');
        if (sl2 && (!sl || sl2 > sl)) sl = sl2;
        if (sl) *sl = L'\0'; else target_dir[0] = L'\0';
    }
    const wchar_t *use_cwd = target_dir[0] ? target_dir : NULL;

    wchar_t hook_dll[MAX_PATH * 4];
    int is_probe_child = (wcsstr(rest_args, L"--gl-probe-child") != NULL);
    int want_hook = ((sync_enabled || panel_alive || is_probe_child) && !is_external_browser && !is_gecko_browser && !is_excluded_app &&
                     find_sibling_tz_hook_dll(hook_dll, sizeof(hook_dll) / sizeof(hook_dll[0])) &&
                     is_pe_x64(target));

    BOOL inherit_h = cli_mode ? TRUE : FALSE;
    BOOL ok = FALSE;
    if (want_hook) {
        ok = CreateProcessW(target, cmd_buf, NULL, NULL, inherit_h, CREATE_SUSPENDED, NULL, use_cwd, &si, &pi);
        if (ok) {
            inject_dll_into_process(pi.hProcess, hook_dll);
            if (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                ZeroMemory(&pi, sizeof(pi));
                ok = FALSE;
            } else {
                ResumeThread(pi.hThread);
            }
        }
    }
    if (!ok) {
        ok = CreateProcessW(target, cmd_buf, NULL, NULL, inherit_h, 0, NULL, use_cwd, &si, &pi);
    }
    if (!ok) {
        ShellExecuteW(NULL, L"open", target, rest_args[0] ? rest_args : NULL, use_cwd, nShowCmd ? nShowCmd : SW_SHOWNORMAL);
        HeapFree(GetProcessHeap(), 0, cmd_buf);
        return 0;
    }

    DWORD exit_code = 0;
    if (wait_for_exit) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &exit_code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    HeapFree(GetProcessHeap(), 0, cmd_buf);
    return (int)exit_code;
}
