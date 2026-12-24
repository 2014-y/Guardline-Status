#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <wchar.h>
#include <string.h>
#include <stdio.h>
#include <stdint.h>
#include <limits.h>

/*
 * GuardlineTzHook.dll
 * 1) Per-process Win32 timezone virtualization bound strictly to Guardline Panel lifecycle:
 *    - Active ONLY while named kernel mutex "Local\GuardlineRegionSyncActive" exists (held by RouterPanel.exe)
 *      AND %APPDATA%\RouterPanel\exit_region_env.json has "enabled": true.
 * 2) Per-process OAuth & external HTTP(S) URL kernel routing:
 *    - Active while Guardline Panel / Account Center is running ("Local\GuardlinePanelRunning",
 *      "Local\GuardlineRegionSyncActive", or "ClaudeSwitcher_SingleInstance").
 *    - Intercepts ShellExecuteExW / ShellExecuteW HTTP(S) launches (such as Claude Desktop OAuth sign-in)
 *      and dispatches them to sibling GuardlineAiLauncher.exe --gl-open-url <url>, opening inside the
 *      user's selected browser kernel (Firefox / Fingerprint-Chromium / LibreWolf / Brave / Custom, etc.)
 *      with per-account profile isolation instead of leaking to OS default Chrome/Edge.
 */

/* Force shell32.dll into our static PE import table so it is mapped before DllMain runs. */
volatile const void *g_glKeepShell32Import = (const void *)&ShellExecuteExW;

#pragma pack(push, 1)
typedef struct _REG_TZI_FORMAT {
    LONG Bias;
    LONG StandardBias;
    LONG DaylightBias;
    SYSTEMTIME StandardDate;
    SYSTEMTIME DaylightDate;
} REG_TZI_FORMAT;
#pragma pack(pop)

typedef DWORD (WINAPI *PFN_GetTimeZoneInformation)(LPTIME_ZONE_INFORMATION);
typedef DWORD (WINAPI *PFN_GetDynamicTimeZoneInformation)(PDYNAMIC_TIME_ZONE_INFORMATION);
typedef LONG (NTAPI *PFN_RtlQueryDynamicTimeZoneInformation)(PDYNAMIC_TIME_ZONE_INFORMATION);
typedef BOOL (WINAPI *PFN_EnumWindows)(WNDENUMPROC, LPARAM);
typedef HWND (WINAPI *PFN_FindWindowExW)(HWND, HWND, LPCWSTR, LPCWSTR);
typedef DWORD (WINAPI *PFN_GetWindowThreadProcessId)(HWND, LPDWORD);
typedef BOOL (WINAPI *PFN_SendNotifyMessageW)(HWND, UINT, WPARAM, LPARAM);
typedef BOOL (WINAPI *PFN_ShellExecuteExW)(SHELLEXECUTEINFOW *);
typedef HINSTANCE (WINAPI *PFN_ShellExecuteW)(HWND, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, INT);

static HINSTANCE g_hSelfDll = NULL;
static DWORD g_tlsReentry = TLS_OUT_OF_INDEXES;
static PFN_GetTimeZoneInformation g_origGetTzi = NULL;
static PFN_GetDynamicTimeZoneInformation g_origGetDynTzi = NULL;
static PFN_RtlQueryDynamicTimeZoneInformation g_rtlQueryDynTzi = NULL;
static PFN_ShellExecuteExW g_trampShellExecuteExW = NULL;
static PFN_ShellExecuteW g_trampShellExecuteW = NULL;
static CRITICAL_SECTION g_cs;
static int g_csInit = 0;
static volatile LONG g_watcherStarted = 0;

static ULONGLONG g_lastCheckTick = 0;
static int g_active = 0;
static int g_hadSetTz = 0;
static wchar_t g_lastIanaTz[96];
static DYNAMIC_TIME_ZONE_INFORMATION g_cachedDtzi;

static int parse_json_bool_true(const char *buf, const char *key) {
    const char *p = strstr(buf, key);
    if (!p) return 0;
    p += strlen(key);
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ':')) p++;
    return strncmp(p, "true", 4) == 0;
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
        if (*p == '\\' && p[1]) p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return i > 0;
}

static int load_win_tz_from_registry(const wchar_t *win_tz_name, DYNAMIC_TIME_ZONE_INFORMATION *out) {
    if (!win_tz_name || !win_tz_name[0]) return 0;
    wchar_t subkey[256];
    _snwprintf(subkey, 255, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\%ls", win_tz_name);
    subkey[255] = L'\0';
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &hk) != ERROR_SUCCESS) {
        return 0;
    }
    REG_TZI_FORMAT rtzi;
    ZeroMemory(&rtzi, sizeof(rtzi));
    DWORD cb = sizeof(rtzi);
    DWORD type = 0;
    LONG rc = RegQueryValueExW(hk, L"TZI", NULL, &type, (LPBYTE)&rtzi, &cb);
    if (rc != ERROR_SUCCESS || cb != sizeof(rtzi)) {
        RegCloseKey(hk);
        return 0;
    }
    ZeroMemory(out, sizeof(*out));
    out->Bias = rtzi.Bias;
    out->StandardBias = rtzi.StandardBias;
    out->DaylightBias = rtzi.DaylightBias;
    out->StandardDate = rtzi.StandardDate;
    out->DaylightDate = rtzi.DaylightDate;
    wcsncpy(out->TimeZoneKeyName, win_tz_name, 127);
    out->TimeZoneKeyName[127] = L'\0';

    DWORD cbStd = sizeof(out->StandardName) - sizeof(wchar_t);
    if (RegQueryValueExW(hk, L"Std", NULL, &type, (LPBYTE)out->StandardName, &cbStd) != ERROR_SUCCESS || !out->StandardName[0]) {
        wcsncpy(out->StandardName, win_tz_name, 31);
        out->StandardName[31] = L'\0';
    }
    DWORD cbDlt = sizeof(out->DaylightName) - sizeof(wchar_t);
    if (RegQueryValueExW(hk, L"Dlt", NULL, &type, (LPBYTE)out->DaylightName, &cbDlt) != ERROR_SUCCESS || !out->DaylightName[0]) {
        wcsncpy(out->DaylightName, out->StandardName, 31);
        out->DaylightName[31] = L'\0';
    }
    out->DynamicDaylightTimeDisabled = FALSE;
    RegCloseKey(hk);
    return 1;
}

static int dow_first_of_month(int y, int m) {
    static const int t[12] = {0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4};
    if (m < 3) y -= 1;
    return (y + y / 4 - y / 100 + y / 400 + t[m - 1] + 1) % 7;
}

static int days_in_month(int y, int m) {
    static const int md[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m == 2 && ((y % 4 == 0 && y % 100 != 0) || (y % 400 == 0))) return 29;
    return md[m - 1];
}

static int minute_of_year(int y, int m, int d, int hr, int mn) {
    int doy = d - 1;
    for (int i = 1; i < m; i++) doy += days_in_month(y, i);
    return ((doy * 24 + hr) * 60) + mn;
}

static int resolve_transition_min(int year, const SYSTEMTIME *st) {
    int m = (int)st->wMonth;
    if (m < 1 || m > 12) return 0;
    int day = (int)st->wDay;
    if (st->wYear == 0) {
        int first_dow = dow_first_of_month(year, m);
        day = 1 + (((int)st->wDayOfWeek - first_dow + 7) % 7);
        int dim = days_in_month(year, m);
        for (int k = 1; k < (int)st->wDay; k++) {
            if (day + 7 <= dim) day += 7;
        }
    }
    return minute_of_year(year, m, day, (int)st->wHour, (int)st->wMinute);
}

static DWORD compute_tz_id(const TIME_ZONE_INFORMATION *tzi) {
    if (tzi->StandardDate.wMonth == 0 || tzi->DaylightDate.wMonth == 0 || tzi->DaylightBias == 0) {
        return TIME_ZONE_ID_UNKNOWN;
    }
    SYSTEMTIME utc;
    GetSystemTime(&utc);
    int y = (int)utc.wYear;
    int cur_utc = minute_of_year(y, (int)utc.wMonth, (int)utc.wDay, (int)utc.wHour, (int)utc.wMinute);
    int dlt_utc = resolve_transition_min(y, &tzi->DaylightDate) + (int)tzi->Bias + (int)tzi->StandardBias;
    int std_utc = resolve_transition_min(y, &tzi->StandardDate) + (int)tzi->Bias + (int)tzi->DaylightBias;
    int is_dst = (dlt_utc < std_utc)
        ? (cur_utc >= dlt_utc && cur_utc < std_utc)
        : (cur_utc >= dlt_utc || cur_utc < std_utc);
    return is_dst ? TIME_ZONE_ID_DAYLIGHT : TIME_ZONE_ID_STANDARD;
}

static int refresh_virtual_tz_locked(int force_now) {
    ULONGLONG now = GetTickCount64();
    if (!force_now && g_lastCheckTick != 0 && (now - g_lastCheckTick) < 250) {
        return 0;
    }
    g_lastCheckTick = now;

    int prev_active = g_active;
    wchar_t prev_key[128];
    wcsncpy(prev_key, g_cachedDtzi.TimeZoneKeyName, 127);
    prev_key[127] = L'\0';

    const wchar_t *mutex_name = L"Local\\GuardlineRegionSyncActive";
    wchar_t custom_mutex[128];
    DWORD n_mtx = GetEnvironmentVariableW(L"GL_REGION_SYNC_MUTEX", custom_mutex, 127);
    if (n_mtx > 0 && n_mtx < 127) {
        mutex_name = custom_mutex;
    }

    HANDLE hm = OpenMutexW(SYNCHRONIZE, FALSE, mutex_name);
    if (!hm) {
        g_active = 0;
        if (g_hadSetTz) {
            SetEnvironmentVariableW(L"TZ", NULL);
            g_hadSetTz = 0;
            g_lastIanaTz[0] = L'\0';
        }
        return (prev_active != 0);
    }
    CloseHandle(hm);

    wchar_t json_path[MAX_PATH * 2];
    json_path[0] = L'\0';
    DWORD n_ov = GetEnvironmentVariableW(L"GL_EXIT_REGION_ENV_FILE", json_path, MAX_PATH * 2 - 1);
    if (n_ov == 0 || n_ov >= MAX_PATH * 2 - 1) {
        wchar_t appdata[MAX_PATH * 2];
        DWORD n_ap = GetEnvironmentVariableW(L"APPDATA", appdata, MAX_PATH * 2 - 1);
        if (n_ap == 0 || n_ap >= MAX_PATH * 2 - 1) {
            g_active = 0;
            return (prev_active != 0);
        }
        _snwprintf(json_path, MAX_PATH * 2 - 1, L"%ls\\RouterPanel\\exit_region_env.json", appdata);
        json_path[MAX_PATH * 2 - 1] = L'\0';
    }

    HANDLE hf = CreateFileW(json_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        g_active = 0;
        return (prev_active != 0);
    }
    char buf[4096];
    DWORD rd = 0;
    BOOL ok = ReadFile(hf, buf, sizeof(buf) - 1, &rd, NULL);
    CloseHandle(hf);
    if (!ok || rd == 0) {
        g_active = 0;
        return (prev_active != 0);
    }
    buf[rd] = '\0';

    if (!parse_json_bool_true(buf, "\"enabled\"")) {
        g_active = 0;
        if (g_hadSetTz) {
            SetEnvironmentVariableW(L"TZ", NULL);
            g_hadSetTz = 0;
            g_lastIanaTz[0] = L'\0';
        }
        return (prev_active != 0);
    }

    char wtz_a[128], iana_a[96];
    if (!parse_json_str(buf, "\"win_tz\"", wtz_a, sizeof(wtz_a))) {
        g_active = 0;
        return (prev_active != 0);
    }
    wchar_t wtz_w[128];
    MultiByteToWideChar(CP_UTF8, 0, wtz_a, -1, wtz_w, 127);
    wtz_w[127] = L'\0';

    if (parse_json_str(buf, "\"tz\"", iana_a, sizeof(iana_a))) {
        wchar_t iana_w[96];
        MultiByteToWideChar(CP_UTF8, 0, iana_a, -1, iana_w, 95);
        iana_w[95] = L'\0';
        if (iana_w[0] && _wcsicmp(g_lastIanaTz, iana_w) != 0) {
            SetEnvironmentVariableW(L"TZ", iana_w);
            wcsncpy(g_lastIanaTz, iana_w, 95);
            g_lastIanaTz[95] = L'\0';
            g_hadSetTz = 1;
        }
    }

    if (g_active && _wcsicmp(g_cachedDtzi.TimeZoneKeyName, wtz_w) == 0) {
        return 0;
    }

    DYNAMIC_TIME_ZONE_INFORMATION tmp;
    if (load_win_tz_from_registry(wtz_w, &tmp)) {
        g_cachedDtzi = tmp;
        g_active = 1;
        return (!prev_active || _wcsicmp(prev_key, wtz_w) != 0);
    }
    g_active = 0;
    return (prev_active != 0);
}

typedef struct _NOTIFY_CTX {
    DWORD selfPid;
    PFN_GetWindowThreadProcessId pfnGetPid;
    PFN_SendNotifyMessageW pfnSendNotify;
} NOTIFY_CTX;

static BOOL CALLBACK enum_own_hwnd_cb(HWND hwnd, LPARAM lParam) {
    NOTIFY_CTX *ctx = (NOTIFY_CTX *)lParam;
    DWORD pid = 0;
    ctx->pfnGetPid(hwnd, &pid);
    if (pid == ctx->selfPid) {
        ctx->pfnSendNotify(hwnd, WM_TIMECHANGE, 0, 0);
    }
    return TRUE;
}

static void notify_own_process_timechange(void) {
    HMODULE hU32 = GetModuleHandleW(L"user32.dll");
    if (!hU32) return;
    PFN_EnumWindows pEnum = (PFN_EnumWindows)GetProcAddress(hU32, "EnumWindows");
    PFN_FindWindowExW pFindEx = (PFN_FindWindowExW)GetProcAddress(hU32, "FindWindowExW");
    PFN_GetWindowThreadProcessId pGetPid = (PFN_GetWindowThreadProcessId)GetProcAddress(hU32, "GetWindowThreadProcessId");
    PFN_SendNotifyMessageW pSendNotify = (PFN_SendNotifyMessageW)GetProcAddress(hU32, "SendNotifyMessageW");
    if (!pGetPid || !pSendNotify) return;

    NOTIFY_CTX ctx;
    ctx.selfPid = GetCurrentProcessId();
    ctx.pfnGetPid = pGetPid;
    ctx.pfnSendNotify = pSendNotify;

    if (pEnum) {
        pEnum(enum_own_hwnd_cb, (LPARAM)&ctx);
    }
    if (pFindEx) {
        HWND cur = NULL;
        for (int guard = 0; guard < 512; guard++) {
            cur = pFindEx(HWND_MESSAGE, cur, NULL, NULL);
            if (!cur) break;
            DWORD pid = 0;
            pGetPid(cur, &pid);
            if (pid == ctx.selfPid) {
                pSendNotify(cur, WM_TIMECHANGE, 0, 0);
            }
        }
    }
}

static DWORD WINAPI tz_watcher_thread(LPVOID param) {
    (void)param;
    for (;;) {
        Sleep(1800);
        if (!g_csInit) break;
        int changed = 0;
        EnterCriticalSection(&g_cs);
        changed = refresh_virtual_tz_locked(1);
        LeaveCriticalSection(&g_cs);
        if (changed) {
            notify_own_process_timechange();
        }
    }
    return 0;
}

static void ensure_watcher_started(void) {
    if (InterlockedCompareExchange(&g_watcherStarted, 1, 0) == 0) {
        HANDLE ht = CreateThread(NULL, 0, tz_watcher_thread, NULL, 0, NULL);
        if (ht) CloseHandle(ht);
    }
}

static void write_abs_jmp(void *dst, const void *target) {
    BYTE patch[14];
    patch[0] = 0xFF;
    patch[1] = 0x25;
    patch[2] = 0x00; patch[3] = 0x00; patch[4] = 0x00; patch[5] = 0x00;
    *(const void **)(patch + 6) = target;
    DWORD oldProt = 0;
    if (VirtualProtect(dst, 14, PAGE_EXECUTE_READWRITE, &oldProt)) {
        memcpy(dst, patch, 14);
        VirtualProtect(dst, 14, oldProt, &oldProt);
        FlushInstructionCache(GetCurrentProcess(), dst, 14);
    }
}

/* ---------- x64 Prolog Decoder & Trampoline Installer for ShellExecute* ---------- */

static void *alloc_exec_near(void *near_addr, size_t size) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    uintptr_t gran = (uintptr_t)(si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000);
    uintptr_t base = ((uintptr_t)near_addr) & ~(gran - 1);
    uintptr_t max_dist = 0x58000000ULL; /* ~1.37 GB: safely within signed 32-bit RIP disp */
    uintptr_t min_va = (uintptr_t)si.lpMinimumApplicationAddress;
    uintptr_t max_va = (uintptr_t)si.lpMaximumApplicationAddress;

    for (uintptr_t step = gran; step < max_dist; step += gran) {
        if (base >= step && (base - step) >= min_va) {
            void *p = VirtualAlloc((void *)(base - step), size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (p) return p;
        }
        if ((base + step) < max_va) {
            void *p = VirtualAlloc((void *)(base + step), size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (p) return p;
        }
    }
    return VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
}

static int decode_modrm_tail(const uint8_t *code, int pos, int *out_rip_disp_off) {
    uint8_t m = code[pos++];
    uint8_t mod = (m >> 6) & 3;
    uint8_t rm = m & 7;
    if (mod == 3) return pos;
    if (rm == 4) {
        uint8_t sib = code[pos++];
        if (mod == 0 && (sib & 7) == 5) pos += 4;
    } else if (mod == 0 && rm == 5) {
        *out_rip_disp_off = pos;
        pos += 4;
    }
    if (mod == 1) pos += 1;
    else if (mod == 2) pos += 4;
    return pos;
}

static int decode_x64_prolog_insn(const uint8_t *code, int *out_rip_disp_off) {
    *out_rip_disp_off = -1;
    int pos = 0;
    int rex_w = 0;
    int op16 = 0;
    while (pos < 8) {
        uint8_t b = code[pos];
        if (b >= 0x40 && b <= 0x4F) { rex_w = (b & 8) != 0; pos++; continue; }
        if (b == 0x66) { op16 = 1; pos++; continue; }
        if (b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x3E || b == 0x64 || b == 0x65) { pos++; continue; }
        break;
    }
    uint8_t op = code[pos++];
    if ((op >= 0x50 && op <= 0x5F) || op == 0x90) return pos;
    if (op >= 0xB8 && op <= 0xBF) return pos + (rex_w ? 8 : (op16 ? 2 : 4));
    if (op >= 0xB0 && op <= 0xB7) return pos + 1;
    if (op == 0xE9 || op == 0xE8) {
        *out_rip_disp_off = pos;
        return pos + 4;
    }
    if (op == 0x0F) {
        uint8_t op2 = code[pos++];
        if (op2 == 0x1F) return decode_modrm_tail(code, pos, out_rip_disp_off);
        return 0;
    }
    if (op == 0x88 || op == 0x89 || op == 0x8A || op == 0x8B || op == 0x8D ||
        op == 0x31 || op == 0x33 || op == 0x29 || op == 0x2B || op == 0x39 ||
        op == 0x3B || op == 0x84 || op == 0x85) {
        return decode_modrm_tail(code, pos, out_rip_disp_off);
    }
    if (op == 0x80 || op == 0x83 || op == 0xC1 || op == 0xC6 || op == 0x6B) {
        return decode_modrm_tail(code, pos, out_rip_disp_off) + 1;
    }
    if (op == 0x81 || op == 0xC7 || op == 0x69) {
        return decode_modrm_tail(code, pos, out_rip_disp_off) + (op16 ? 2 : 4);
    }
    if (op == 0xFF) {
        uint8_t m = code[pos];
        uint8_t reg = (m >> 3) & 7;
        if (reg == 6) {
            return decode_modrm_tail(code, pos, out_rip_disp_off);
        }
        if (m == 0x25) {
            int32_t disp = *(const int32_t *)(code + pos + 1);
            if (disp == 0) return 0; /* Already a 14-byte absolute indirect jmp */
            *out_rip_disp_off = pos + 1;
            return pos + 5;
        }
        return 0;
    }
    return 0;
}

static void write_rel32_jmp(void *dst, const void *relay, int pad_nops) {
    intptr_t rel = (intptr_t)relay - (intptr_t)((uint8_t *)dst + 5);
    BYTE patch[16];
    patch[0] = 0xE9;
    *(int32_t *)(patch + 1) = (int32_t)rel;
    int total = 5 + (pad_nops > 0 && pad_nops <= 8 ? pad_nops : 0);
    for (int i = 5; i < total; i++) patch[i] = 0x90;
    DWORD oldProt = 0;
    if (VirtualProtect(dst, (SIZE_T)total, PAGE_EXECUTE_READWRITE, &oldProt)) {
        memcpy(dst, patch, (size_t)total);
        VirtualProtect(dst, (SIZE_T)total, oldProt, &oldProt);
        FlushInstructionCache(GetCurrentProcess(), dst, (SIZE_T)total);
    }
}

static void *install_trampoline_x64(void *target, const void *detour) {
    if (!target || !detour) return NULL;
    const uint8_t *src = (const uint8_t *)target;
    if (src[0] == 0xFF && src[1] == 0x25 && *(const int32_t *)(src + 2) == 0) {
        return NULL;
    }
    uint8_t *tramp = (uint8_t *)alloc_exec_near(target, 96);
    if (!tramp) return NULL;

    /* Place 14-byte absolute jump relay at tramp + 64 so target only needs a 5-byte E9 rel32 patch! */
    uint8_t *relay = tramp + 64;
    relay[0] = 0xFF;
    relay[1] = 0x25;
    *(uint32_t *)(relay + 2) = 0;
    *(uint64_t *)(relay + 6) = (uint64_t)(uintptr_t)detour;

    intptr_t rel_to_relay = (intptr_t)relay - (intptr_t)(src + 5);
    int use_rel5 = (rel_to_relay >= INT32_MIN && rel_to_relay <= INT32_MAX);
    int min_patch = use_rel5 ? 5 : 14;

    /* Windows 11 24H2+ 6-byte import forwarding stub: FF 25 <disp32> (jmp qword ptr [rip + disp32]) */
    if (use_rel5 && src[0] == 0xFF && src[1] == 0x25) {
        int32_t disp = *(const int32_t *)(src + 2);
        void * const *pSlot = (void * const *)(src + 6 + (intptr_t)disp);
        void *real_fn = *pSlot;
        if (!real_fn || real_fn == detour) {
            VirtualFree(tramp, 0, MEM_RELEASE);
            return NULL;
        }
        tramp[0] = 0xFF;
        tramp[1] = 0x25;
        *(uint32_t *)(tramp + 2) = 0;
        *(uint64_t *)(tramp + 6) = (uint64_t)(uintptr_t)real_fn;
        FlushInstructionCache(GetCurrentProcess(), tramp, 96);
        write_rel32_jmp(target, relay, 1);
        return tramp;
    }

    int src_off = 0;
    int dst_off = 0;
    while (src_off < min_patch) {
        int rip_off = -1;
        int len = decode_x64_prolog_insn(src + src_off, &rip_off);
        if (len <= 0 || src_off + len > 40 || dst_off + len + 16 > 64) {
            VirtualFree(tramp, 0, MEM_RELEASE);
            return NULL;
        }
        if (rip_off >= 0 && src[src_off] == 0xE9) {
            int32_t old_rel = *(const int32_t *)(src + src_off + rip_off);
            uintptr_t abs_dst = (uintptr_t)(src + src_off + len) + (intptr_t)old_rel;
            tramp[dst_off + 0] = 0xFF;
            tramp[dst_off + 1] = 0x25;
            *(uint32_t *)(tramp + dst_off + 2) = 0;
            *(uint64_t *)(tramp + dst_off + 6) = (uint64_t)abs_dst;
            dst_off += 14;
            src_off += len;
            continue;
        }
        memcpy(tramp + dst_off, src + src_off, (size_t)len);
        if (rip_off >= 0) {
            int32_t old_disp = *(const int32_t *)(src + src_off + rip_off);
            uintptr_t abs_target = (uintptr_t)(src + src_off + len) + (intptr_t)old_disp;
            intptr_t new_disp = (intptr_t)abs_target - (intptr_t)(tramp + dst_off + len);
            if (new_disp < INT32_MIN || new_disp > INT32_MAX) {
                VirtualFree(tramp, 0, MEM_RELEASE);
                return NULL;
            }
            *(int32_t *)(tramp + dst_off + rip_off) = (int32_t)new_disp;
        }
        src_off += len;
        dst_off += len;
    }

    tramp[dst_off + 0] = 0xFF;
    tramp[dst_off + 1] = 0x25;
    *(uint32_t *)(tramp + dst_off + 2) = 0;
    *(uint64_t *)(tramp + dst_off + 6) = (uint64_t)(src + src_off);
    FlushInstructionCache(GetCurrentProcess(), tramp, 96);

    if (use_rel5) {
        write_rel32_jmp(target, relay, src_off - 5);
    } else {
        write_abs_jmp(target, detour);
    }
    return tramp;
}

static int in_hook_reentry(void) {
    if (g_tlsReentry == TLS_OUT_OF_INDEXES) return 0;
    return TlsGetValue(g_tlsReentry) != NULL;
}

static void set_hook_reentry(int val) {
    if (g_tlsReentry != TLS_OUT_OF_INDEXES) {
        TlsSetValue(g_tlsReentry, val ? (LPVOID)1 : NULL);
    }
}

static int is_open_verb(const wchar_t *verb) {
    return (verb == NULL || verb[0] == L'\0' || _wcsicmp(verb, L"open") == 0);
}

static int is_http_or_https_url(const wchar_t *s) {
    if (!s) return 0;
    while (*s == L' ' || *s == L'\t') s++;
    if (_wcsnicmp(s, L"https://", 8) != 0 && _wcsnicmp(s, L"http://", 7) != 0) return 0;
    for (const wchar_t *p = s; *p; p++) {
        if (*p == L'"' || *p == L'\r' || *p == L'\n') return 0;
    }
    return 1;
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

static int is_guardline_panel_alive(void) {
    wchar_t no_hook[16];
    DWORD n_nh = GetEnvironmentVariableW(L"GL_NO_URL_HOOK", no_hook, 15);
    if (n_nh > 0 && wcscmp(no_hook, L"1") == 0) return 0;

    wchar_t custom_mtx[128];
    DWORD n_cm = GetEnvironmentVariableW(L"GL_PANEL_ALIVE_MUTEX", custom_mtx, 127);
    if (n_cm > 0 && n_cm < 127) {
        return has_named_mutex(custom_mtx);
    }
    if (has_named_mutex(L"Local\\GuardlinePanelRunning")) return 1;
    if (has_named_mutex(L"Local\\GuardlineRegionSyncActive")) return 1;
    if (has_named_mutex(L"ClaudeSwitcher_SingleInstance")) return 1;
    return 0;
}

static int dispatch_url_via_ai_launcher(const wchar_t *raw_url, HANDLE *out_hProcess) {
    if (out_hProcess) *out_hProcess = NULL;
    if (!g_hSelfDll || !raw_url) return 0;
    while (*raw_url == L' ' || *raw_url == L'\t') raw_url++;
    size_t ulen = wcslen(raw_url);
    if (ulen == 0 || ulen > 8192) return 0;

    wchar_t dll_dir[MAX_PATH * 4];
    DWORD n = GetModuleFileNameW(g_hSelfDll, dll_dir, (DWORD)(sizeof(dll_dir) / sizeof(dll_dir[0])) - 1);
    if (n == 0 || n >= (sizeof(dll_dir) / sizeof(dll_dir[0])) - 1) return 0;
    dll_dir[n] = L'\0';
    wchar_t *sl = wcsrchr(dll_dir, L'\\');
    wchar_t *sl2 = wcsrchr(dll_dir, L'/');
    if (sl2 && (!sl || sl2 > sl)) sl = sl2;
    if (!sl) return 0;
    *sl = L'\0';

    wchar_t launcher[MAX_PATH * 4];
    _snwprintf(launcher, (sizeof(launcher) / sizeof(launcher[0])) - 1, L"%ls\\GuardlineAiLauncher.exe", dll_dir);
    launcher[(sizeof(launcher) / sizeof(launcher[0])) - 1] = L'\0';
    DWORD attr = GetFileAttributesW(launcher);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) return 0;

    size_t cmd_cap = ulen + MAX_PATH * 4 + 64;
    wchar_t *cmd_buf = (wchar_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cmd_cap * sizeof(wchar_t));
    if (!cmd_buf) return 0;
    _snwprintf(cmd_buf, cmd_cap - 1, L"\"%ls\" --gl-open-url \"%ls\"", launcher, raw_url);
    cmd_buf[cmd_cap - 1] = L'\0';

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessW(launcher, cmd_buf, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, dll_dir, &si, &pi);
    HeapFree(GetProcessHeap(), 0, cmd_buf);
    if (!ok) return 0;

    CloseHandle(pi.hThread);
    if (out_hProcess) {
        *out_hProcess = pi.hProcess;
    } else {
        CloseHandle(pi.hProcess);
    }
    return 1;
}

static BOOL WINAPI Hook_ShellExecuteExW(SHELLEXECUTEINFOW *pExecInfo) {
    if (pExecInfo && !in_hook_reentry() &&
        is_open_verb(pExecInfo->lpVerb) &&
        is_http_or_https_url(pExecInfo->lpFile) &&
        is_guardline_panel_alive()) {
        BOOL want_proc = (pExecInfo->fMask & SEE_MASK_NOCLOSEPROCESS) != 0;
        HANDLE hProc = NULL;
        if (dispatch_url_via_ai_launcher(pExecInfo->lpFile, want_proc ? &hProc : NULL)) {
            pExecInfo->hInstApp = (HINSTANCE)(ULONG_PTR)42;
            if (want_proc) pExecInfo->hProcess = hProc;
            return TRUE;
        }
    }
    if (!g_trampShellExecuteExW) return FALSE;
    set_hook_reentry(1);
    BOOL res = g_trampShellExecuteExW(pExecInfo);
    set_hook_reentry(0);
    return res;
}

static HINSTANCE WINAPI Hook_ShellExecuteW(HWND hwnd, LPCWSTR lpOperation, LPCWSTR lpFile,
                                           LPCWSTR lpParameters, LPCWSTR lpDirectory, INT nShowCmd) {
    if (!in_hook_reentry() &&
        is_open_verb(lpOperation) &&
        is_http_or_https_url(lpFile) &&
        is_guardline_panel_alive()) {
        if (dispatch_url_via_ai_launcher(lpFile, NULL)) {
            return (HINSTANCE)(ULONG_PTR)42;
        }
    }
    if (!g_trampShellExecuteW) return (HINSTANCE)(ULONG_PTR)2;
    set_hook_reentry(1);
    HINSTANCE res = g_trampShellExecuteW(hwnd, lpOperation, lpFile, lpParameters, lpDirectory, nShowCmd);
    set_hook_reentry(0);
    return res;
}

static int query_native_dtzi(PDYNAMIC_TIME_ZONE_INFORMATION pdtzi) {
    ZeroMemory(pdtzi, sizeof(*pdtzi));
    if (g_rtlQueryDynTzi && g_rtlQueryDynTzi(pdtzi) == 0) {
        if ((pdtzi->StandardName[0] == L'@' || !pdtzi->StandardName[0]) && pdtzi->TimeZoneKeyName[0]) {
            DYNAMIC_TIME_ZONE_INFORMATION reg_dtzi;
            if (load_win_tz_from_registry(pdtzi->TimeZoneKeyName, &reg_dtzi)) {
                memcpy(pdtzi->StandardName, reg_dtzi.StandardName, sizeof(pdtzi->StandardName));
                memcpy(pdtzi->DaylightName, reg_dtzi.DaylightName, sizeof(pdtzi->DaylightName));
            } else {
                wcsncpy(pdtzi->StandardName, pdtzi->TimeZoneKeyName, 31);
                pdtzi->StandardName[31] = L'\0';
                wcsncpy(pdtzi->DaylightName, pdtzi->TimeZoneKeyName, 31);
                pdtzi->DaylightName[31] = L'\0';
            }
        }
        return 1;
    }
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        wchar_t key_name[128];
        ZeroMemory(key_name, sizeof(key_name));
        DWORD cb = sizeof(key_name) - sizeof(wchar_t);
        DWORD type = 0;
        LONG rc = RegQueryValueExW(hk, L"TimeZoneKeyName", NULL, &type, (LPBYTE)key_name, &cb);
        RegCloseKey(hk);
        if (rc == ERROR_SUCCESS && key_name[0] && load_win_tz_from_registry(key_name, pdtzi)) {
            return 1;
        }
    }
    return 0;
}

static DWORD WINAPI Hook_GetDynamicTimeZoneInformation(PDYNAMIC_TIME_ZONE_INFORMATION pdtzi) {
    if (!pdtzi || !g_csInit) return TIME_ZONE_ID_INVALID;
    ensure_watcher_started();
    EnterCriticalSection(&g_cs);
    refresh_virtual_tz_locked(0);
    if (g_active) {
        *pdtzi = g_cachedDtzi;
        DWORD id = compute_tz_id((const TIME_ZONE_INFORMATION *)pdtzi);
        LeaveCriticalSection(&g_cs);
        return id;
    }
    LeaveCriticalSection(&g_cs);
    if (query_native_dtzi(pdtzi)) {
        return compute_tz_id((const TIME_ZONE_INFORMATION *)pdtzi);
    }
    return TIME_ZONE_ID_UNKNOWN;
}

static DWORD WINAPI Hook_GetTimeZoneInformation(LPTIME_ZONE_INFORMATION ptzi) {
    if (!ptzi || !g_csInit) return TIME_ZONE_ID_INVALID;
    DYNAMIC_TIME_ZONE_INFORMATION dtzi;
    DWORD id = Hook_GetDynamicTimeZoneInformation(&dtzi);
    if (id == TIME_ZONE_ID_INVALID) return TIME_ZONE_ID_INVALID;
    ptzi->Bias = dtzi.Bias;
    ptzi->StandardBias = dtzi.StandardBias;
    ptzi->DaylightBias = dtzi.DaylightBias;
    ptzi->StandardDate = dtzi.StandardDate;
    ptzi->DaylightDate = dtzi.DaylightDate;
    memcpy(ptzi->StandardName, dtzi.StandardName, sizeof(ptzi->StandardName));
    memcpy(ptzi->DaylightName, dtzi.DaylightName, sizeof(ptzi->DaylightName));
    return id;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_hSelfDll = hinst;
        g_tlsReentry = TlsAlloc();
        DisableThreadLibraryCalls(hinst);
        InitializeCriticalSection(&g_cs);
        g_csInit = 1;
        HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
        if (hNt) {
            g_rtlQueryDynTzi = (PFN_RtlQueryDynamicTimeZoneInformation)GetProcAddress(hNt, "RtlQueryDynamicTimeZoneInformation");
        }
        HMODULE hKb = GetModuleHandleW(L"kernelbase.dll");
        if (!hKb) hKb = GetModuleHandleW(L"kernel32.dll");
        if (hKb) {
            g_origGetDynTzi = (PFN_GetDynamicTimeZoneInformation)GetProcAddress(hKb, "GetDynamicTimeZoneInformation");
            g_origGetTzi = (PFN_GetTimeZoneInformation)GetProcAddress(hKb, "GetTimeZoneInformation");
            if (g_origGetDynTzi) {
                write_abs_jmp((void *)g_origGetDynTzi, (const void *)&Hook_GetDynamicTimeZoneInformation);
            }
            if (g_origGetTzi) {
                write_abs_jmp((void *)g_origGetTzi, (const void *)&Hook_GetTimeZoneInformation);
            }
        }
        HMODULE hSh = GetModuleHandleW(L"shell32.dll");
        if (hSh) {
            void *pExW = (void *)GetProcAddress(hSh, "ShellExecuteExW");
            void *pShW = (void *)GetProcAddress(hSh, "ShellExecuteW");
            if (pExW) {
                g_trampShellExecuteExW = (PFN_ShellExecuteExW)install_trampoline_x64(pExW, (const void *)&Hook_ShellExecuteExW);
            }
            if (pShW) {
                g_trampShellExecuteW = (PFN_ShellExecuteW)install_trampoline_x64(pShW, (const void *)&Hook_ShellExecuteW);
            }
        }
    } else if (reason == DLL_PROCESS_DETACH && reserved == NULL) {
        if (g_tlsReentry != TLS_OUT_OF_INDEXES) {
            TlsFree(g_tlsReentry);
            g_tlsReentry = TLS_OUT_OF_INDEXES;
        }
    }
    return TRUE;
}
